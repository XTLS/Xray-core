package http

import (
	"bufio"
	"context"
	gotls "crypto/tls"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2/hpack"
)

type dialerFunc func(context.Context, net.Destination) (stat.Connection, error)

func (f dialerFunc) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	return f(ctx, dest)
}

func TestH2TunnelChromium(t *testing.T) {
	ct, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	pair, err := gotls.X509KeyPair(ct.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	client, server := gonet.Pipe()
	defer server.Close()
	c := &Client{parent: &outbound.Handler{Transport: dialerFunc(func(context.Context, net.Destination) (stat.Connection, error) {
		return tls.Client(client, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}), nil
	})}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go c.setUpHTTPTunnel(ctx, net.TCPDestination(net.LocalHostIP, 443), "example.com:443", nil, nil, nil)

	conn := gotls.Server(server, &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h2"}})
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(nil, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	f, err := fr.ReadFrame()
	if s, ok := f.(*http2.SettingsFrame); !ok {
		t.Fatal(f, err)
	} else if v, _ := s.Value(http2.SettingInitialWindowSize); v != 6<<20 {
		t.Fatalf("INITIAL_WINDOW_SIZE %d, want 6 MiB like Chromium", v)
	}
	for {
		if f, err = fr.ReadFrame(); err != nil {
			t.Fatal(err)
		}
		if h, ok := f.(*http2.MetaHeadersFrame); ok {
			var names []string
			for _, f := range h.PseudoFields() {
				names = append(names, f.Name+"="+f.Value)
			}
			if want := []string{":method=CONNECT", ":authority=example.com:443"}; !slices.Equal(names, want) {
				t.Errorf("pseudo headers %v, want %v", names, want)
			}
			if slices.ContainsFunc(h.Fields, func(f hpack.HeaderField) bool { return f.Name == "accept-encoding" }) {
				t.Error("a tunnel does not ask for compression")
			}
			return
		}
	}
}

// The headers go with the fingerprint, but an empty User-Agent of the user stays empty.
func TestTunnelHeadersOfFingerprint(t *testing.T) {
	for _, c := range []struct {
		fingerprint string
		header      []*Header
		want        string
	}{{"", nil, "Chrome/"}, {"firefox", nil, "Firefox/"}, {"firefox", []*Header{{Key: "User-Agent", Value: ""}}, ""}} {
		client, server := gonet.Pipe()
		h := &Client{parent: &outbound.Handler{
			StreamSettings: &internet.MemoryStreamConfig{SecuritySettings: &tls.Config{Fingerprint: c.fingerprint}},
			Transport:      dialerFunc(func(context.Context, net.Destination) (stat.Connection, error) { return client, nil }),
		}}
		go h.setUpHTTPTunnel(context.Background(), net.TCPDestination(net.LocalHostIP, 80), "example.com:443", nil, c.header, nil)
		req, err := http.ReadRequest(bufio.NewReader(server))
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		if ua := req.UserAgent(); !strings.Contains(ua, c.want) || c.want == "" && (ua != "" || req.Header.Get("Accept-Language") != "") {
			t.Errorf("fingerprint %q, headers %v: User-Agent %q", c.fingerprint, c.header, ua)
		}
	}
}

func TestRefusedTunnelKeepsOthers(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "refused.com:443" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.(http.Flusher).Flush()
		b := make([]byte, 5)
		for {
			if _, err := io.ReadFull(r.Body, b); err != nil {
				return
			}
			w.Write(b)
			w.(http.Flusher).Flush()
		}
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	c := &Client{parent: &outbound.Handler{Transport: dialerFunc(func(context.Context, net.Destination) (stat.Connection, error) {
		conn, err := gonet.Dial("tcp", s.Listener.Addr().String())
		return tls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}), err
	})}}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := c.setUpHTTPTunnel(ctx, net.Destination{}, "example.com:443", nil, nil, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.setUpHTTPTunnel(ctx, net.Destination{}, "refused.com:443", nil, nil, []byte("hello")); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("got %v, want the status", err)
	}
	conn.Write([]byte("world"))
	b := make([]byte, 10)
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != "helloworld" {
		t.Errorf("got %q, %v", b, err)
	}
}
