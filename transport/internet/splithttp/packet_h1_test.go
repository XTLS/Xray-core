package splithttp

import (
	"bufio"
	"context"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func TestPacketH1(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != "test payload" {
			t.Errorf("body %q, error %v", data, err)
		}
		switch calls.Add(1) {
		case 1:
			io.WriteString(w, "ack")
		case 2:
			w.Header().Set("Connection", "close")
		case 3:
			http.Error(w, "rejected", http.StatusForbidden)
		default:
			t.Error("unexpected replay")
		}
	}))
	defer srv.Close()
	dest, err := net.ParseDestination("tcp:" + srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := createHTTPClient(dest, &internet.MemoryStreamConfig{ProtocolSettings: &Config{}}).(*DefaultDialerClient)
	defer c.Close()
	for i, seq := range []string{"0", "1", "2"} {
		var connected, wrote atomic.Bool
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				connected.Store(true)
				if info.Reused != (i == 1) {
					t.Errorf("packet %s reused=%t", seq, info.Reused)
				}
			},
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if !connected.Load() {
					t.Error("reported write before getting a connection")
				}
				wrote.Store(true)
			},
		})
		err := c.PostPacket(ctx, srv.URL+"/", "session", seq, buf.MergeBytes(nil, []byte("test payload")))
		if !wrote.Load() {
			t.Error("missing write notification")
		}
		if i < 2 && err != nil {
			t.Fatal(err)
		}
		if i == 2 && (err == nil || !strings.Contains(err.Error(), "403")) {
			t.Fatalf("expected HTTP 403, got %v", err)
		}
	}
}

// Hold packet 0 while packet 1 finishes. A free connection must not let
// packet 2 overtake the server's two-packet reorder window.
func TestPacketH1ResponseWindow(t *testing.T) {
	received := make(chan string, 3)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		seq := path.Base(r.URL.Path)
		received <- seq + string(b)
		if seq == "0" {
			<-release
		}
	}))
	defer srv.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	dest, err := net.ParseDestination("tcp:" + srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := Dial(t.Context(), dest, &internet.MemoryStreamConfig{ProtocolSettings: &Config{Mode: "packet-up", ScMaxBufferedPosts: 2, ScMaxEachPostBytes: &RangeConfig{From: 1, To: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	take := func(want string) {
		t.Helper()
		select {
		case got := <-received:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("missing %s", want)
		}
	}
	take("0a")
	take("1b")
	select {
	case got := <-received:
		t.Fatalf("packet %s sent before packet 0 was acknowledged", got)
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	take("2c")
}

// Fail a reused socket before a single byte of the next request is accepted.
type staleUploadConn struct {
	net.Conn
	stale atomic.Bool
}

func (c *staleUploadConn) Write(b []byte) (int, error) {
	if c.stale.Load() {
		return 0, io.ErrClosedPipe
	}
	return c.Conn.Write(b)
}

func TestPacketH1Retry(t *testing.T) {
	var received atomic.Int32
	payload := strings.Repeat("test", 16384)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != payload {
			t.Errorf("received %d bytes, error %v", len(b), err)
		}
		received.Add(1)
	}))
	defer srv.Close()
	dest, err := net.ParseDestination("tcp:" + srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := createHTTPClient(dest, &internet.MemoryStreamConfig{ProtocolSettings: &Config{}}).(*DefaultDialerClient)
	defer c.Close()
	dial := c.uploadTransport.DialContext
	c.uploadTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &staleUploadConn{Conn: conn}, nil
	}
	var retried atomic.Bool
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if info.Reused {
			info.Conn.(*staleUploadConn).stale.Store(true)
			retried.Store(true)
		}
	}})
	for _, seq := range []string{"0", "1"} {
		if err := c.PostPacket(ctx, srv.URL+"/", "session", seq, buf.MergeBytes(nil, []byte(payload))); err != nil {
			t.Fatal(err)
		}
	}
	if !retried.Load() || received.Load() != 2 {
		t.Fatalf("stale socket exercised=%t, received=%d", retried.Load(), received.Load())
	}
}

func TestPacketH1BlockedWrite(t *testing.T) {
	client, peer := stdnet.Pipe()
	defer peer.Close()
	defer client.Close()
	c := &DefaultDialerClient{client: &http.Client{}, transportConfig: &Config{}, uploadTransport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return client, nil },
	}}
	defer c.Close()
	gotConn := make(chan struct{})
	wrote := make(chan struct{})
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { close(gotConn) },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				close(wrote)
			}
		},
	})
	result := make(chan error, 1)
	go func() {
		result <- c.PostPacket(ctx, "http://example.test/", "session", "0", buf.MergeBytes(nil, []byte(strings.Repeat("a", 65536))))
	}()
	select {
	case <-gotConn:
	case <-time.After(3 * time.Second):
		t.Fatal("missing connection")
	}
	select {
	case <-wrote:
		t.Fatal("write reported while pipe blocked")
	case <-time.After(50 * time.Millisecond):
	}
	peer.SetDeadline(time.Now().Add(3 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(peer))
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, req.Body)
	req.Body.Close()
	if err != nil || n != 65536 {
		t.Fatalf("received %d bytes, error %v", n, err)
	}
	select {
	case <-wrote:
	case <-time.After(3 * time.Second):
		t.Fatal("write blocked on response")
	}
	if _, err := io.WriteString(peer, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}
