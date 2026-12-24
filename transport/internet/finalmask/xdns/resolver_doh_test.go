package xdns

import (
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestDOHResolverChromium(t *testing.T) {
	ct, ctHash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	pair, err := gotls.X509KeyPair(ct.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	listen := func(t *testing.T, protos ...string) gonet.Listener {
		ln, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: protos})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	resolver := func(t *testing.T, ln gonet.Listener) Resolver {
		r, err := NewDOHResolver(context.Background(), &ResolverProto{
			Addr:      "https://" + ln.Addr().String() + "/dns-query",
			Worker:    1,
			TlsConfig: &tls.Config{PinnedPeerCertSha256: [][]byte{ctHash[:]}, NextProtocol: []string{"h2", "http/1.1"}},
		}, &internet.MaskDialer{OwnerCtx: context.Background(), DialTCP: func(ctx context.Context, dest net.Destination) (net.Conn, error) {
			return gonet.Dial("tcp", dest.NetAddr())
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Close)
		return r
	}
	// The answer is the HTTP version and the query.
	echo := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		fmt.Fprint(w, req.ProtoMajor)
		io.Copy(w, req.Body)
	})
	answers := func(r Resolver) <-chan string {
		ch := make(chan string, 8)
		go func() {
			for p := make([]byte, 64); ; {
				n, err := r.Read(p)
				if err != nil {
					return
				}
				ch <- string(p[:n])
			}
		}()
		return ch
	}

	t.Run("address", func(t *testing.T) {
		for url, want := range map[string]string{
			"https://пример.рф/dns-query":   "tcp:xn--e1afmkfd.xn--p1ai:443",
			"https://[::1]:8443/dns-query":  "tcp:[::1]:8443",
			"https://dns.example/dns-query": "tcp:dns.example:443",
		} {
			dests := make(chan net.Destination, 1)
			r, err := NewDOHResolver(context.Background(), &ResolverProto{Addr: url, Worker: 1, TlsConfig: &tls.Config{}},
				&internet.MaskDialer{OwnerCtx: context.Background(), DialTCP: func(ctx context.Context, dest net.Destination) (net.Conn, error) {
					dests <- dest
					return nil, io.EOF
				}})
			if err != nil {
				t.Fatal(err)
			}
			r.Send([]byte("query"))
			if dest := <-dests; dest.String() != want {
				t.Errorf("%s: dialed %s, want %s", url, dest, want)
			}
			r.Close()
		}
	})

	t.Run("h2", func(t *testing.T) {
		ln := listen(t, "h2")
		resolver(t, ln).Send([]byte("query"))
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
			t.Fatal(err)
		}
		f, err := http2.NewFramer(nil, conn).ReadFrame()
		if s, ok := f.(*http2.SettingsFrame); !ok {
			t.Fatal(f, err)
		} else if v, _ := s.Value(http2.SettingInitialWindowSize); v != 6<<20 {
			t.Fatalf("INITIAL_WINDOW_SIZE %d, want 6 MiB like Chromium", v)
		}
	})

	t.Run("http/1.1", func(t *testing.T) {
		ln := listen(t, "http/1.1")
		go http.Serve(ln, echo)
		r := resolver(t, ln)
		r.Send([]byte("query"))
		select {
		case a := <-answers(r):
			if a != "1query" {
				t.Fatalf("got %q", a)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no answer")
		}
	})

	t.Run("ALPN change", func(t *testing.T) {
		var h1 atomic.Bool
		ln, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{GetConfigForClient: func(*gotls.ClientHelloInfo) (*gotls.Config, error) {
			protos := []string{"h2"}
			if h1.Load() {
				protos = []string{"http/1.1"}
			}
			return &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: protos}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var mu sync.Mutex
		var conns []gonet.Conn
		go (&http.Server{Handler: echo, ConnState: func(c gonet.Conn, s http.ConnState) {
			if s == http.StateNew {
				mu.Lock()
				conns = append(conns, c)
				mu.Unlock()
			}
		}}).Serve(ln)
		r := resolver(t, ln)
		got := answers(r)
		ask := func(want string) {
			for range 5 {
				r.Send([]byte("query"))
				select {
				case a := <-got:
					if a == want {
						return
					}
				case <-time.After(2 * time.Second):
				}
			}
			t.Fatalf("no %q", want)
		}
		ask("2query")
		h1.Store(true) // The server drops h2 and comes back with http/1.1 only
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		ask("1query")
	})
}
