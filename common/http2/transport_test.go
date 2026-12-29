package http2

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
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
