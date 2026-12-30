package xdrive

import (
	"context"
	gotls "crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestServiceClientChromium(t *testing.T) {
	ct, ctHash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	pair, err := gotls.X509KeyPair(ct.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := func(proto string) *gotls.Config {
		return &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{proto}}
	}
	client := func(h1Hosts *sync.Map) *http.Client {
		clientSec := &tls.Config{PinnedPeerCertSha256: [][]byte{ctHash[:]}, NextProtocol: []string{"h2", "http/1.1"}}
		settings := &internet.MemoryStreamConfig{ProtocolSettings: &Config{}, SecurityType: "tls", SecuritySettings: clientSec}
		c := &http.Client{Transport: newServiceTransport(context.Background(), h1Hosts, settings, 10*time.Second, 4)}
		t.Cleanup(func() { c.Transport.(*serviceTransport).Close() })
		return c
	}

	t.Run("h2", func(t *testing.T) {
		ln, err := gotls.Listen("tcp", "127.0.0.1:0", serverTLS("h2"))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		got := make(chan *http2.SettingsFrame, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if _, err := io.ReadFull(c, make([]byte, len(http2.ClientPreface))); err != nil {
				return
			}
			f, _ := http2.NewFramer(nil, c).ReadFrame()
			s, _ := f.(*http2.SettingsFrame)
			got <- s
		}()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost:"+port(ln)+"/", nil)
		go client(new(sync.Map)).Do(req)
		select {
		case s := <-got:
			if s == nil {
				t.Fatal("no SETTINGS")
			}
			if v, _ := s.Value(http2.SettingInitialWindowSize); v != 6291456 {
				t.Errorf("INITIAL_WINDOW_SIZE %d, want 6291456", v)
			}
			if v, _ := s.Value(http2.SettingHeaderTableSize); v != 65536 {
				t.Errorf("HEADER_TABLE_SIZE %d, want 65536", v)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timeout")
		}
	})

	t.Run("http/1.1", func(t *testing.T) {
		ln, err := gotls.Listen("tcp", "127.0.0.1:0", serverTLS("http/1.1"))
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })}
		go srv.Serve(ln)
		defer srv.Close()
		h1Hosts := new(sync.Map)
		host := "localhost:" + port(ln)
		resp, err := client(h1Hosts).Get("https://" + host + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 1 || string(body) != "ok" {
			t.Fatalf("%s %q", resp.Proto, body)
		}
		if _, ok := h1Hosts.Load(host); !ok {
			t.Error("the host is not in h1Hosts")
		}
	})
}

func TestChromiumH2Fallback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
	defer srv.Close()
	h1Hosts := new(sync.Map)
	rt := &browserH2{h1: srv.Client().Transport.(*http.Transport), h1Hosts: h1Hosts, h2: &http2.Transport{
		DialTLSContext: func(context.Context, string, string, *gotls.Config) (net.Conn, error) { return nil, errHTTP1 },
	}}
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader("hello"))
	io.ReadAll(req.Body) // As if a retry of h2 had sent it already.
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello" {
		t.Errorf("the server got %q", body)
	}
	if _, ok := h1Hosts.Load(srv.Listener.Addr().String()); !ok {
		t.Error("the host is not in h1Hosts")
	}
}

func port(ln net.Listener) string {
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p
}
