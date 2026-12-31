package http2

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

// The frames and the order of headers are those of Firefox 162 on Linux for a POST of a fetch() with cache: "no-store".
func TestFirefoxFirstFrames(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	tr := &Transport{Browser: Firefox, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return client, nil }}
	go func() {
		req, _ := http.NewRequest("POST", "https://example.com/x?y", bytes.NewReader(make([]byte, 5)))
		for _, k := range []string{
			"Pragma", "Sec-Fetch-Site", "Cookie", "X-Own", "Origin", "User-Agent", "Cache-Control", "Authorization", "Sec-Fetch-Dest",
			"Accept-Language", "Content-Type", "Referer", "Accept", "Sec-Fetch-Mode",
		} {
			req.Header[k] = []string{"v"}
		}
		tr.RoundTrip(req)
	}()

	server.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, len(clientPreface))); err != nil {
		t.Fatal(err)
	}
	fr := NewFramer(server, server)
	fr.ReadMetaHeaders = hpack.NewDecoder(firefoxHeaderTableSize, nil)
	read := func() Frame {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	var settings []Setting
	read().(*SettingsFrame).ForeachSetting(func(s Setting) error { settings = append(settings, s); return nil })
	if want := []Setting{{1, 65536}, {2, 0}, {4, 131072}, {5, 16384}}; !slices.Equal(settings, want) {
		t.Error("settings ", settings, ", want ", want)
	}
	if f := read().(*WindowUpdateFrame); f.StreamID != 0 || f.Increment != 12517377 {
		t.Error("connection window ", f)
	}
	h := read().(*MetaHeadersFrame)
	if want := (PriorityParam{Weight: 21}); h.StreamID != 3 || h.Priority != want {
		t.Error("stream ", h.StreamID, " priority ", h.Priority)
	}
	var names []string
	for _, f := range h.Fields {
		names = append(names, f.Name)
	}
	if want := []string{
		":method", ":path", ":authority", ":scheme", "user-agent", "accept", "accept-language", "accept-encoding", "referer", "x-own",
		"content-type", "authorization", "content-length", "origin", "cookie", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
		"pragma", "cache-control", "te",
	}; !slices.Equal(names, want) {
		t.Error("headers ", names, ", want ", want)
	}
	if f := read().(*WindowUpdateFrame); f.StreamID != 3 || f.Increment != 12451840 {
		t.Error("stream window ", f)
	}
}

func TestFirefoxWindowUpdates(t *testing.T) {
	f := inflow{hold: firefoxHold(firefoxWindow)}
	f.init(firefoxWindow)
	for got := 0; got < firefoxWindow; got += minMaxFrameSize {
		f.take(minMaxFrameSize)
		if n := f.add(minMaxFrameSize); n != 0 && n != 4<<20 {
			t.Fatal("window update of ", n, ", want 4 MiB")
		}
	}
	if f.unsent != 0 {
		t.Error("not given back: ", f.unsent)
	}
}

// firefoxAgainst is a client whose connections all go to serve.
func firefoxAgainst(t *testing.T, serve func(*Framer)) (*Transport, *atomic.Int32) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.ReadFull(conn, make([]byte, len(clientPreface)))
				fr := NewFramer(conn, conn)
				fr.WriteSettings(Setting{SettingMaxFrameSize, 1 << 20})
				serve(fr)
			}()
		}
	}()
	var dials atomic.Int32
	tr := &Transport{Browser: Firefox, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
		dials.Add(1)
		return net.Dial("tcp", ln.Addr().String())
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return tr, &dials
}

func TestFirefoxInformationalResponse(t *testing.T) {
	tr, _ := firefoxAgainst(t, func(fr *Framer) {
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if h, ok := f.(*HeadersFrame); ok {
				var b bytes.Buffer
				enc := hpack.NewEncoder(&b)
				for i, status := range []string{"103", "204"} {
					b.Reset()
					enc.WriteField(hpack.HeaderField{Name: ":status", Value: status})
					fr.WriteHeaders(HeadersFrameParam{StreamID: h.StreamID, BlockFragment: b.Bytes(), EndHeaders: true, EndStream: i == 1})
				}
			}
		}
	})
	req, _ := http.NewRequest("GET", "https://example.com/", nil)
	if resp, err := tr.RoundTrip(req); err != nil || resp.StatusCode != 204 {
		t.Fatal(resp, err)
	}
}

func TestFirefoxFirstStreamIsNotRetriedAfterGoAway(t *testing.T) {
	tr, dials := firefoxAgainst(t, func(fr *Framer) {
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if _, ok := f.(*HeadersFrame); ok {
				fr.WriteGoAway(0, ErrCodeEnhanceYourCalm, nil)
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://example.com/", nil)
	if _, err := tr.RoundTrip(req); err == nil || dials.Load() != 1 {
		t.Fatal(dials.Load(), " dials, ", err)
	}
}

func TestFirefoxDataSize(t *testing.T) {
	for _, length := range []int64{-1, 1 << 20} {
		sizes := make(chan int, 100)
		tr, _ := firefoxAgainst(t, func(fr *Framer) {
			fr.SetMaxReadFrameSize(1 << 20)
			for {
				f, err := fr.ReadFrame()
				if err != nil {
					return
				}
				if d, ok := f.(*DataFrame); ok {
					sizes <- len(d.Data())
				}
			}
		})
		req, _ := http.NewRequest("POST", "https://example.com/", io.NopCloser(bytes.NewReader(make([]byte, 1<<20))))
		req.ContentLength = length
		go tr.RoundTrip(req)
		if n := <-sizes; n != firefoxMaxData {
			t.Errorf("length %d: DATA of %d", length, n)
		}
	}
}

// The first byte has the kind of the literal and the index of the name, as captured from the browsers.
func TestBrowserPathIsNotIndexed(t *testing.T) {
	for browser, first := range map[Browser]byte{Chromium: 4, Firefox: 5, Safari: 4} {
		cc := &ClientConn{t: &Transport{Browser: browser}}
		cc.henc = hpack.NewEncoder(&cc.hbuf)
		for _, path := range []string{"/a?b=c", "/&&&&", "/" + strings.Repeat("x", 100), "/" + strings.Repeat("path/", 300)} {
			for range 2 {
				cc.hbuf.Reset()
				cc.writeHeader(":path", path)
				fields, err := hpack.NewDecoder(4096, nil).DecodeFull(cc.hbuf.Bytes())
				if err != nil || len(fields) != 1 || fields[0].Name != ":path" || fields[0].Value != path {
					t.Fatal(browser, fields, err)
				}
				if cc.hbuf.Bytes()[0] != first {
					t.Errorf("browser %d, %s: first byte %#x, want %d", browser, path, cc.hbuf.Bytes()[0], first)
				}
			}
		}
	}
}
