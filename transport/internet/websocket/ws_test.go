package websocket_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	gorilla "github.com/gorilla/websocket"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	. "github.com/xtls/xray-core/transport/internet/websocket"
)

func dialTestWebSocket(t *testing.T, server *httptest.Server, ed uint32) net.Conn {
	t.Helper()
	addr := server.Listener.Addr().(*net.TCPAddr)
	conn, err := Dial(t.Context(), net.TCPDestination(net.LocalHostIP, net.Port(addr.Port)), &internet.MemoryStreamConfig{
		ProtocolSettings: &Config{Ed: ed},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func awaitWebSocket[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WebSocket")
		var zero T
		return zero
	}
}

func TestEarlyDataWebSocket(t *testing.T) {
	for _, ed := range []uint32{0, 3, 8} {
		t.Run(fmt.Sprint(ed), func(t *testing.T) {
			const first, second = "early", "frame"
			arrived := make(chan string, 3)
			upgrade := make(chan struct{})
			release := sync.OnceFunc(func() { close(upgrade) })
			defer release()
			peerResult := make(chan error, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				arrived <- r.Header.Get("Sec-WebSocket-Protocol")
				<-upgrade
				upgrader := gorilla.Upgrader{}
				peer, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					peerResult <- err
					return
				}
				defer peer.Close()
				peer.SetReadDeadline(time.Now().Add(3 * time.Second))
				frames := []string{second}
				if ed < uint32(len(first)) {
					frames = []string{first, second}
				}
				for _, want := range frames {
					_, frame, err := peer.ReadMessage()
					if err != nil || string(frame) != want {
						peerResult <- fmt.Errorf("read frame %q, %v, want %q", frame, err, want)
						return
					}
				}
				peerResult <- peer.WriteMessage(gorilla.BinaryMessage, []byte("ok"))
			}))
			t.Cleanup(server.Close)
			if ed == 0 {
				release()
			}
			conn := dialTestWebSocket(t, server, ed)
			if ed > 0 {
				if err := conn.SetDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("expired read error = %v", err)
				}
				if _, err := conn.Write([]byte(first)); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("expired write error = %v", err)
				}
				if err := conn.SetDeadline(time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			if err := conn.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			read := make(chan error, 1)
			go func() {
				var reply [2]byte
				_, err := io.ReadFull(conn, reply[:])
				if err == nil && string(reply[:]) != "ok" {
					err = fmt.Errorf("unexpected response %q", reply)
				}
				read <- err
			}()
			writes := make(chan error, 2)
			write := func(s string) {
				n, err := conn.Write([]byte(s))
				if err == nil && n != len(s) {
					err = io.ErrShortWrite
				}
				writes <- err
			}
			if ed == 0 {
				write(first)
			} else {
				go write(first)
			}
			want := ""
			if ed >= uint32(len(first)) {
				want = base64.RawURLEncoding.EncodeToString([]byte(first))
			}
			if got := awaitWebSocket(t, arrived); got != want {
				t.Fatalf("upgrade early data = %q, want %q", got, want)
			}
			if ed == 0 {
				write(second)
			} else {
				go write(second)
				release()
			}
			for _, result := range []<-chan error{writes, writes, read, peerResult} {
				if err := awaitWebSocket(t, result); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-arrived:
				t.Fatal("more than one WebSocket upgrade")
			default:
			}
		})
	}
}

func TestEarlyDataCloseDuringUpgrade(t *testing.T) {
	arrived, upgrade := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(upgrade) })
	defer release()
	peerResult := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-upgrade
		upgrader := gorilla.Upgrader{}
		peer, err := upgrader.Upgrade(w, r, nil)
		if err == nil {
			defer peer.Close()
			peer.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, _, err = peer.ReadMessage()
			if err == nil {
				err = errors.New("received an unexpected frame after Close")
			} else if gorilla.IsCloseError(err, gorilla.CloseNormalClosure) {
				err = nil
			}
		}
		peerResult <- err
	}))
	t.Cleanup(server.Close)
	conn := dialTestWebSocket(t, server, 8)
	first, next, read := make(chan error, 1), make(chan error, 1), make(chan error, 1)
	go func() { _, err := conn.Write([]byte("early")); first <- err }()
	awaitWebSocket(t, arrived)
	go func() { _, err := conn.Read(make([]byte, 1)); read <- err }()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := awaitWebSocket(t, read); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("waiting reader error = %v, want deadline exceeded", err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	go func() { _, err := conn.Read(make([]byte, 1)); read <- err }()
	go func() { _, err := conn.Write([]byte("next")); next <- err }()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	for _, result := range []<-chan error{read, next} {
		if err := awaitWebSocket(t, result); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("waiting operation error = %v, want closed pipe", err)
		}
	}
	release()
	if err := awaitWebSocket(t, first); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("first write error = %v, want closed pipe", err)
	}
	if err := awaitWebSocket(t, peerResult); err != nil {
		t.Fatalf("late socket was not closed cleanly: %v", err)
	}
}

func TestEarlyDataUpgradeFailureWakesReader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(server.Close)
	conn := dialTestWebSocket(t, server, 8)
	read := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); read <- err }()
	if _, err := conn.Write([]byte("early")); err == nil {
		t.Fatal("write succeeded after the server rejected the upgrade")
	} else if got := awaitWebSocket(t, read); got != err {
		t.Fatalf("reader error = %v, want the handshake error %v", got, err)
	}
}

func Test_listenWSAndDial(t *testing.T) {
	listenPort := tcp.PickPort()
	listen, err := ListenWS(context.Background(), net.LocalHostIP, listenPort, &internet.MemoryStreamConfig{
		ProtocolName: "websocket",
		ProtocolSettings: &Config{
			Path: "ws",
		},
	}, func(conn stat.Connection) {
		go func(c stat.Connection) {
			defer c.Close()

			var b [1024]byte
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, err := c.Read(b[:])
			if err != nil {
				return
			}

			common.Must2(c.Write([]byte("Response")))
		}(conn)
	})
	common.Must(err)

	ctx := context.Background()
	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "websocket",
		ProtocolSettings: &Config{Path: "ws"},
	}
	conn, err := Dial(ctx, net.TCPDestination(net.DomainAddress("localhost"), listenPort), streamSettings)

	common.Must(err)
	_, err = conn.Write([]byte("Test connection 1"))
	common.Must(err)

	var b [1024]byte
	n, err := conn.Read(b[:])
	common.Must(err)
	if string(b[:n]) != "Response" {
		t.Error("response: ", string(b[:n]))
	}

	common.Must(conn.Close())
	conn, err = Dial(ctx, net.TCPDestination(net.DomainAddress("localhost"), listenPort), streamSettings)
	common.Must(err)
	_, err = conn.Write([]byte("Test connection 2"))
	common.Must(err)
	n, err = conn.Read(b[:])
	common.Must(err)
	if string(b[:n]) != "Response" {
		t.Error("response: ", string(b[:n]))
	}
	common.Must(conn.Close())

	common.Must(listen.Close())
}

func TestDialWithRemoteAddr(t *testing.T) {
	listenPort := tcp.PickPort()
	listen, err := ListenWS(context.Background(), net.LocalHostIP, listenPort, &internet.MemoryStreamConfig{
		ProtocolName: "websocket",
		ProtocolSettings: &Config{
			Path: "ws",
		},
		SocketSettings: &internet.SocketConfig{
			TrustedXForwardedFor: []string{"X-Forwarded-For"},
		},
	}, func(conn stat.Connection) {
		go func(c stat.Connection) {
			defer c.Close()

			var b [1024]byte
			_, err := c.Read(b[:])
			// common.Must(err)
			if err != nil {
				return
			}

			_, err = c.Write([]byte(c.RemoteAddr().String()))
			common.Must(err)
		}(conn)
	})
	common.Must(err)

	conn, err := Dial(context.Background(), net.TCPDestination(net.DomainAddress("localhost"), listenPort), &internet.MemoryStreamConfig{
		ProtocolName:     "websocket",
		ProtocolSettings: &Config{Path: "ws", Header: map[string]string{"X-Forwarded-For": "1.1.1.1"}},
	})

	common.Must(err)
	_, err = conn.Write([]byte("Test connection 1"))
	common.Must(err)

	var b [1024]byte
	n, err := conn.Read(b[:])
	common.Must(err)
	if string(b[:n]) != "1.1.1.1:0" {
		t.Error("response: ", string(b[:n]))
	}

	common.Must(listen.Close())
}

func Test_listenWSAndDial_TLS(t *testing.T) {
	listenPort := tcp.PickPort()
	if runtime.GOARCH == "arm64" {
		return
	}

	start := time.Now()

	ct, ctHash := cert.MustGenerate(nil, cert.CommonName("localhost"))

	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName: "websocket",
		ProtocolSettings: &Config{
			Path: "wss",
		},
		SecurityType: "tls",
		SecuritySettings: &tls.Config{
			Certificate:          []*tls.Certificate{tls.ParseCertificate(ct)},
			PinnedPeerCertSha256: [][]byte{ctHash[:]},
		},
	}
	listen, err := ListenWS(context.Background(), net.LocalHostIP, listenPort, streamSettings, func(conn stat.Connection) {
		go func() {
			_ = conn.Close()
		}()
	})
	common.Must(err)
	defer listen.Close()

	conn, err := Dial(context.Background(), net.TCPDestination(net.DomainAddress("localhost"), listenPort), streamSettings)
	common.Must(err)
	_ = conn.Close()

	end := time.Now()
	if !end.Before(start.Add(time.Second * 5)) {
		t.Error("end: ", end, " start: ", start)
	}
}
