package http2

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func serve(t *testing.T, conf *http.HTTP2Config, handler http.HandlerFunc) *httptest.Server {
	s := httptest.NewUnstartedServer(handler)
	s.Config.HTTP2 = conf
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestMoreRequestsThanStreams(t *testing.T) {
	s := serve(t, &http.HTTP2Config{MaxConcurrentStreams: 2}, func(http.ResponseWriter, *http.Request) {
		time.Sleep(10 * time.Millisecond)
	})
	tr := &Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, StrictMaxConcurrentStreams: true}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	get := func() {
		req, _ := http.NewRequestWithContext(ctx, "GET", s.URL, nil)
		if resp, err := tr.RoundTrip(req); err != nil {
			t.Error(err)
		} else {
			resp.Body.Close()
		}
	}
	get() // the client learns the limit
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(get)
	}
	wg.Wait()
}

func TestCloseIdleConnectionsInUse(t *testing.T) {
	s := serve(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	for _, started := range []bool{true, false} {
		tr := &Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		req, _ := http.NewRequest("GET", s.URL, nil)
		cc, err := tr.connPool().GetClientConn(req, s.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if !started {
			tr.CloseIdleConnections()
		}
		if resp, err := cc.RoundTrip(req); err == nil {
			tr.CloseIdleConnections()
			resp.Body.Close()
		}
		time.Sleep(100 * time.Millisecond)
		if !cc.State().Closed {
			t.Errorf("request started before %v: the connection is still open", started)
		}
	}
}

func TestServerWithoutSettings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		go io.Copy(io.Discard, server)
		tr := &Transport{Browser: Chromium, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return client, nil }}
		req, _ := http.NewRequest("GET", "https://example.com/", nil)
		if _, err := tr.RoundTrip(req); !errors.Is(err, errNoSettings) {
			t.Error(err)
		}
	})
}

func TestTimedOutDialIsNotRepeated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dials := 0
		tr := &Transport{DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			dials++
			ctx, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				req, _ := http.NewRequestWithContext(ctx, "GET", "https://example.com/", nil)
				tr.RoundTrip(req)
			})
		}
		wg.Wait()
		if dials != 1 {
			t.Error(dials, " dials")
		}
	})
}

func TestCancelWithBlockedUpload(t *testing.T) {
	s := serve(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	tr := &Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithCancel(t.Context())
	upload, w := io.Pipe()
	defer w.Close()
	req, _ := http.NewRequestWithContext(ctx, "POST", s.URL, upload)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(5*time.Second, func() { w.Close() })
	cancel()
	start := time.Now()
	if _, err := resp.Body.Read(make([]byte, 1)); err == nil || time.Since(start) > 4*time.Second {
		t.Error("the response ended after ", time.Since(start), " with ", err)
	}
}
