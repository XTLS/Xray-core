package splithttp_test

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	. "github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// Every POST has to be answered although the connection moves to another XMUX client again and again.
func TestUploadSurvivesXmuxRetirement(t *testing.T) {
	const posts = 12
	arrived := make(chan struct{}, posts)
	answer := make(chan struct{})
	var answered, canceled atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		io.Copy(io.Discard, r.Body)
		arrived <- struct{}{}
		select {
		case <-answer:
			answered.Add(1)
		case <-r.Context().Done():
			canceled.Add(1)
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	certHash := sha256.Sum256(server.Certificate().Raw)
	d, err := NewDialer(context.Background(), &internet.MemoryStreamConfig{
		ProtocolName: "xhttp",
		ProtocolSettings: &Config{
			Path:                 "/sh",
			ScMaxEachPostBytes:   &RangeConfig{From: 1, To: 1},
			ScMinPostsIntervalMs: &RangeConfig{From: 1, To: 1},
			Xmux:                 &XmuxConfig{HMaxRequestTimes: &RangeConfig{From: 3, To: 3}},
		},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{ServerName: "example.com", PinnedPeerCertSha256: [][]byte{certHash[:]}},
	})
	common.Must(err)
	defer common.Close(d)
	conn, err := d.Dial(context.Background(), net.DestinationFromAddr(server.Listener.Addr()))
	common.Must(err)
	defer conn.Close()

	common.Must2(conn.Write(make([]byte, posts)))
	timeout := time.After(4 * time.Second)
	for i := range posts {
		select {
		case <-arrived:
		case <-timeout:
			t.Fatalf("only %d of %d POSTs arrived, %d canceled", i, posts, canceled.Load())
		}
	}
	close(answer)
	for answered.Load()+canceled.Load() < posts {
		time.Sleep(time.Millisecond)
	}
	if n := canceled.Load(); n > 0 {
		t.Errorf("%d of %d POSTs were canceled", n, posts)
	}
}

// A client must not be closed between being picked for a connection and being used by it.
func TestConcurrentDialsWithXmuxRetirement(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("x"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()

	const bursts, dials = 25, 40
	var failed atomic.Int32
	for range bursts {
		d, err := NewDialer(context.Background(), &internet.MemoryStreamConfig{
			ProtocolName: "xhttp",
			ProtocolSettings: &Config{
				Path: "/sh",
				Xmux: &XmuxConfig{CMaxReuseTimes: &RangeConfig{From: 1, To: 1}},
			},
		})
		common.Must(err)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range dials {
			wg.Go(func() {
				<-start
				conn, err := d.Dial(context.Background(), net.DestinationFromAddr(server.Listener.Addr()))
				if err != nil {
					failed.Add(1)
					return
				}
				defer conn.Close()
				if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
					failed.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()
		common.Close(d)
	}
	if n := failed.Load(); n > 0 {
		t.Errorf("%d of %d connections failed", n, bursts*dials)
	}
}
