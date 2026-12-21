package xdns

import (
	"context"
	gotls "crypto/tls"
	gonet "net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestDOHResolverCloseWithQueriesInFlight(t *testing.T) {
	ct, ctHash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	pair, err := gotls.X509KeyPair(ct.ToPEM())
	common.Must(err)
	ln, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h2"}})
	common.Must(err)
	defer ln.Close()
	const queries = 4
	got := make(chan struct{}, queries)
	var open atomic.Int32
	go (&http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got <- struct{}{}
			<-r.Context().Done() // No answer until the query is canceled
		}),
		ConnState: func(_ gonet.Conn, s http.ConnState) {
			switch s {
			case http.StateNew:
				open.Add(1)
			case http.StateClosed:
				open.Add(-1)
			}
		},
	}).Serve(ln)

	r, err := NewDOHResolver(context.Background(), &ResolverProto{
		Addr:      "https://" + ln.Addr().String() + "/dns-query",
		Worker:    queries,
		TlsConfig: &tls.Config{PinnedPeerCertSha256: [][]byte{ctHash[:]}},
	}, &internet.MaskDialer{OwnerCtx: context.Background(), DialTCP: func(_ context.Context, dest net.Destination) (net.Conn, error) {
		return gonet.Dial("tcp", dest.NetAddr())
	}})
	common.Must(err)
	for range queries {
		r.Send([]byte("query"))
	}
	for range queries {
		<-got
	}
	r.Close()
	for deadline := time.Now().Add(5 * time.Second); open.Load() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(open.Load(), " connections are still open after Close")
		}
	}
}
