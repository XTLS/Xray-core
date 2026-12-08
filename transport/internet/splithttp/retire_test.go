package splithttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"golang.org/x/net/http2"
)

func TestRetireHTTP2Client(t *testing.T) {
	closed := make(chan struct{}, 1)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("got %s", r.Proto)
		}
		io.Copy(io.Discard, r.Body)
		w.Write([]byte("ok"))
	}))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	tr := &http2.Transport{TLSClientConfig: s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	defer tr.CloseIdleConnections()
	c := &DefaultDialerClient{transportConfig: &Config{}, client: &http.Client{Transport: tr}}
	x := &XmuxClient{XmuxConn: c}
	x.AddRunning()
	if err := c.PostPacket(context.Background(), s.URL+"/", "session", "0", buf.MergeBytes(nil, []byte("packet"))); err != nil {
		t.Fatal(err)
	}
	x.NotUsed.Store(true)
	x.DoneRunning()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("retired HTTP/2 connection remained open")
	}
}

func TestRetireHTTP2AfterDownload(t *testing.T) {
	closed := make(chan struct{}, 1)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("x"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	tr := &http2.Transport{TLSClientConfig: s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	defer tr.CloseIdleConnections()
	c := &DefaultDialerClient{transportConfig: &Config{}, client: &http.Client{Transport: tr}}
	x := &XmuxClient{XmuxConn: c}
	x.AddRunning()
	r, _, _, err := c.OpenStream(context.Background(), s.URL+"/", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := io.ReadFull(r, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	x.NotUsed.Store(true)
	_, w := io.Pipe()
	conn := splitConn{reader: r, writer: w, onClose: x.DoneRunning}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("last download kept a retired HTTP/2 connection open")
	}
}

func TestRetireHTTP2DuringUploads(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	closed := make(chan struct{}, 2)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		<-release
		w.Write([]byte("ok"))
	}))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	tr := &http2.Transport{TLSClientConfig: s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	defer tr.CloseIdleConnections()
	c := &DefaultDialerClient{transportConfig: &Config{}, client: &http.Client{Transport: tr}}
	x := &XmuxClient{XmuxConn: c}
	x.AddRunning()
	results := make(chan error, 2)
	for _, seq := range []string{"0", "1"} {
		go func() {
			results <- c.PostPacket(context.Background(), s.URL+"/", "session", seq, buf.MergeBytes(nil, []byte("packet")))
		}()
		select {
		case <-started:
		case err := <-results:
			close(release)
			t.Fatalf("upload ended before retirement: %v", err)
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("upload did not start")
		}
	}
	x.NotUsed.Store(true)
	x.DoneRunning()
	close(release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("last upload kept a retired HTTP/2 connection open")
	}
}
