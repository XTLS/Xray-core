package websocket

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	gorilla "github.com/gorilla/websocket"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func awaitDialTest[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for the connection operation")
		var result T
		return result
	}
}

func TestDelayDialConnCloseDuringDial(t *testing.T) {
	for _, lateSuccess := range []bool{false, true} {
		name := "error"
		if lateSuccess {
			name = "success"
		}
		t.Run(name, func(t *testing.T) {
			local, peer := net.Pipe()
			t.Cleanup(func() { local.Close(); peer.Close() })
			started := make(chan context.Context, 1)
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			t.Cleanup(unblock)
			conn := newDelayDialConn(t.Context(), 10, func(ctx context.Context, _ []byte) (net.Conn, error) {
				started <- ctx
				<-release
				if lateSuccess {
					return local, nil
				}
				return nil, context.Canceled
			})
			t.Cleanup(func() { conn.Close() })
			written := make(chan error, 1)
			read := make(chan error, 1)
			go func() { _, err := conn.Write([]byte("early")); written <- err }()
			dialCtx := awaitDialTest(t, started)
			go func() { _, err := conn.Read(make([]byte, 1)); read <- err }()
			for range 2 {
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
			}
			awaitDialTest(t, dialCtx.Done())
			for _, operation := range []<-chan error{read, written} {
				if err := awaitDialTest(t, operation); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("operation error = %v, want net.ErrClosed", err)
				}
			}
			unblock()
			awaitDialTest(t, conn.ready)
			if lateSuccess {
				peer.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("peer read error = %v, want EOF from closure of the late connection", err)
				}
			}
		})
	}
}

func TestDelayDialConnDeadlines(t *testing.T) {
	local, peer := net.Pipe()
	t.Cleanup(func() { local.Close(); peer.Close() })
	starts := make(chan struct{}, 1)
	conn := newDelayDialConn(t.Context(), 8, func(context.Context, []byte) (net.Conn, error) {
		starts <- struct{}{}
		return local, nil
	})
	t.Cleanup(func() { conn.Close() })
	past := time.Now().Add(-time.Second)
	if err := conn.SetDeadline(past); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("pre-dial read error = %v, want deadline exceeded", err)
	}
	if _, err := conn.Write([]byte("early")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("pre-dial write error = %v, want deadline exceeded", err)
	}
	select {
	case <-starts:
		t.Fatal("the expired write started a handshake")
	default:
	}
	if err := conn.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(past.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Write([]byte("early")); n != 5 || err != nil {
		t.Fatalf("write after clearing its deadline = %d, %v", n, err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("established read error = %v, want the pending read deadline", err)
	}
}

func TestDelayDialConnDeadlineChangesWhileWaiting(t *testing.T) {
	started := make(chan struct{})
	conn := newDelayDialConn(t.Context(), 8, func(ctx context.Context, _ []byte) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	t.Cleanup(func() { conn.Close() })
	read := make(chan error, 1)
	written := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); read <- err }()
	go func() { _, err := conn.Write([]byte("early")); written <- err }()
	awaitDialTest(t, started)
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := awaitDialTest(t, read); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("waiting reader error = %v, want deadline exceeded", err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := awaitDialTest(t, written); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("waiting writer error = %v, want deadline exceeded", err)
	}
	awaitDialTest(t, conn.ready)
}

func TestDelayDialConnPublishesToAllWaiters(t *testing.T) {
	local, peer := net.Pipe()
	t.Cleanup(func() { local.Close(); peer.Close() })
	peer.SetDeadline(time.Now().Add(3 * time.Second))
	early := make(chan string, 2)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	conn := newDelayDialConn(t.Context(), 8, func(_ context.Context, data []byte) (net.Conn, error) {
		early <- string(data)
		<-release
		return local, nil
	})
	t.Cleanup(func() { conn.Close() })
	writes := make(chan error, 2)
	reads := make(chan error, 2)
	go func() { _, err := conn.Write([]byte("early")); writes <- err }()
	if data := awaitDialTest(t, early); data != "early" {
		t.Fatalf("handshake payload = %q, want early", data)
	}
	if conn.LocalAddr() != nil || conn.RemoteAddr() != nil {
		t.Fatal("addresses were visible before the handshake completed")
	}
	go func() { _, err := conn.Write([]byte("frame")); writes <- err }()
	for range 2 {
		go func() { _, err := conn.Read(make([]byte, 1)); reads <- err }()
	}
	addresses := make(chan struct{})
	go func() {
		defer close(addresses)
		for range 100 {
			conn.LocalAddr()
			conn.RemoteAddr()
		}
	}()
	unblock()
	if _, err := peer.Write([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 5)
	if _, err := io.ReadFull(peer, frame); err != nil || string(frame) != "frame" {
		t.Fatalf("peer received %q, %v, want the second write only", frame, err)
	}
	for range 2 {
		for _, operation := range []<-chan error{reads, writes} {
			if err := awaitDialTest(t, operation); err != nil {
				t.Fatal(err)
			}
		}
	}
	awaitDialTest(t, addresses)
	if conn.LocalAddr() == nil || conn.RemoteAddr() == nil {
		t.Fatal("addresses are missing after publication")
	}
	select {
	case data := <-early:
		t.Fatalf("unexpected second handshake with %q", data)
	default:
	}
}

func TestDelayDialConnEarlyDataOnWire(t *testing.T) {
	for _, limit := range []uint32{3, 8} {
		const first = "early"
		const second = "frame"
		result := make(chan string, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			header := r.Header.Get("Sec-WebSocket-Protocol")
			upgrader := gorilla.Upgrader{}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				result <- err.Error()
				return
			}
			defer conn.Close()
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, frame, err := conn.ReadMessage()
			if err != nil {
				result <- err.Error()
				return
			}
			result <- header + ":" + string(frame)
		}))
		t.Cleanup(server.Close)
		conn, err := Dial(t.Context(), xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(server.Listener.Addr().(*net.TCPAddr).Port)), &internet.MemoryStreamConfig{
			ProtocolSettings: &Config{Ed: limit},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if n, err := conn.Write([]byte(first)); n != len(first) || err != nil {
			t.Fatalf("first write = %d, %v", n, err)
		}
		want := ":" + first
		if limit >= uint32(len(first)) {
			if n, err := conn.Write([]byte(second)); n != len(second) || err != nil {
				t.Fatalf("second write = %d, %v", n, err)
			}
			want = base64.RawURLEncoding.EncodeToString([]byte(first)) + ":" + second
		}
		if got := awaitDialTest(t, result); got != want {
			t.Fatalf("handshake header and first frame = %q, want %q", got, want)
		}
	}
}

func TestDelayDialConnCancelsHTTPUpgrade(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			close(stopped)
		case <-time.After(3 * time.Second):
		}
	}))
	t.Cleanup(server.Close)
	conn, err := Dial(t.Context(), xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(server.Listener.Addr().(*net.TCPAddr).Port)), &internet.MemoryStreamConfig{
		ProtocolSettings: &Config{Ed: 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	written := make(chan error, 1)
	go func() { _, err := conn.Write([]byte("early")); written <- err }()
	awaitDialTest(t, started)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := awaitDialTest(t, written); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("active write error = %v, want net.ErrClosed", err)
	}
	awaitDialTest(t, stopped)
	awaitDialTest(t, conn.(*delayDialConn).ready)
}

type blockedFrameConn struct {
	net.Conn
	block     chan struct{}
	started   chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *blockedFrameConn) Write(b []byte) (int, error) {
	select {
	case <-c.block:
		close(c.started)
		<-c.closed
		return 0, net.ErrClosed
	default:
		return c.Conn.Write(b)
	}
}

func (c *blockedFrameConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestWebSocketWriteDeadlineInterruptsActiveFrame(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := gorilla.Upgrader{}
		peer, err := upgrader.Upgrade(w, r, nil)
		if err == nil {
			defer peer.Close()
			peer.SetReadDeadline(time.Now().Add(3 * time.Second))
			peer.ReadMessage()
		}
	}))
	t.Cleanup(server.Close)
	var socket *blockedFrameConn
	dialer := gorilla.Dialer{NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		socket = &blockedFrameConn{Conn: raw, block: make(chan struct{}), started: make(chan struct{}), closed: make(chan struct{})}
		return socket, nil
	}}
	ws, _, err := dialer.DialContext(t.Context(), "ws://"+server.Listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.Close() })
	conn := NewConnection(ws, ws.RemoteAddr(), nil, 0)
	close(socket.block)
	written := make(chan error, 1)
	go func() { _, err := conn.Write([]byte("frame")); written <- err }()
	awaitDialTest(t, socket.started)
	if err := conn.SetWriteDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := awaitDialTest(t, written); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("active frame error = %v, want deadline exceeded", err)
	}
}
