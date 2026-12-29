package http2

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2/hpack"
)

func TestChromiumFirstFrames(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	tr := &Transport{Browser: Chromium, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return client, nil }}
	go func() {
		req, _ := http.NewRequest("POST", "https://example.com/x?y", bytes.NewReader(make([]byte, 10)))
		for _, k := range []string{"Priority", "Referer", "Sec-CH-UA", "Accept", "User-Agent", "Pragma", "X-Own", "Sec-CH-UA-Platform"} {
			req.Header[k] = []string{"v"}
		}
		req.Header["Priority"] = []string{"u=0, i"} // A navigation, the HEADERS get the weight of it
		tr.RoundTrip(req)
	}()

	server.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, len(clientPreface))); err != nil {
		t.Fatal(err)
	}
	fr := NewFramer(server, server)
	fr.ReadMetaHeaders = hpack.NewDecoder(chromiumHeaderTableSize, nil)
	f, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	var settings []Setting
	f.(*SettingsFrame).ForeachSetting(func(s Setting) error { settings = append(settings, s); return nil })
	if want := []Setting{{1, 65536}, {2, 0}, {4, 6291456}, {6, 262144}}; !slices.Equal(settings, want) {
		t.Error("settings ", settings, ", want ", want)
	}
	if f, err = fr.ReadFrame(); err != nil || f.(*WindowUpdateFrame).Increment != 15663105 {
		t.Error("window update ", f, err)
	}
	if f, err = fr.ReadFrame(); err != nil {
		t.Fatal(err)
	}
	h := f.(*MetaHeadersFrame)
	if want := (PriorityParam{Exclusive: true, Weight: 255}); h.Priority != want {
		t.Error("priority ", h.Priority, ", want ", want)
	}
	var names []string
	for _, f := range h.Fields {
		names = append(names, f.Name)
	}
	if want := []string{
		":method", ":authority", ":scheme", ":path", "content-length", "pragma", "x-own", "sec-ch-ua-platform", "user-agent",
		"sec-ch-ua", "accept", "referer", "accept-encoding", "priority",
	}; !slices.Equal(names, want) {
		t.Error("headers ", names, ", want ", want)
	}
}

// Responses that nobody reads fill their own windows, which are more than that of the connection together.
func TestChromiumStalledStreams(t *testing.T) {
	const size = 20 << 20
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := make([]byte, 64<<10)
		for n := 0; n < size; n += len(p) {
			if _, err := w.Write(p); err != nil {
				return
			}
		}
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	tr := &Transport{Browser: Chromium, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	get := func() *http.Response {
		req, _ := http.NewRequestWithContext(ctx, "GET", s.URL, nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for range 4 {
		defer get().Body.Close()
	}
	time.Sleep(500 * time.Millisecond) // for the four to take all they can
	resp := get()
	defer resp.Body.Close()
	if n, err := io.Copy(io.Discard, resp.Body); n != size || err != nil {
		t.Error("read ", n, " of ", size, ", ", err)
	}
}

// The priority takes 5 bytes of the first HEADERS, so a big header block must still fit the frame size.
func TestChromiumBigHeaders(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	tr := &Transport{Browser: Chromium, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return client, nil }}
	pad := strings.Repeat("X", 40000)
	go func() {
		req, _ := http.NewRequest("GET", "https://example.com/", nil)
		req.Header.Set("X-Padding", pad)
		tr.RoundTrip(req)
	}()

	server.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, len(clientPreface))); err != nil {
		t.Fatal(err)
	}
	fr := NewFramer(server, server)
	fr.SetMaxReadFrameSize(minMaxFrameSize)
	fr.ReadMetaHeaders = hpack.NewDecoder(chromiumHeaderTableSize, nil)
	for range 2 { // settings and window update
		if _, err := fr.ReadFrame(); err != nil {
			t.Fatal(err)
		}
	}
	f, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if v := f.(*MetaHeadersFrame).PseudoValue("method"); v != "GET" {
		t.Error("method ", v)
	}
	if !slices.ContainsFunc(f.(*MetaHeadersFrame).Fields, func(h hpack.HeaderField) bool { return h.Value == pad }) {
		t.Error("x-padding lost")
	}
}

// An empty Accept-Encoding in the request must not go out twice instead of gzip.
func TestChromiumAcceptEncoding(t *testing.T) {
	for _, vv := range [][]string{nil, {""}} {
		req, _ := http.NewRequest("GET", "https://example.com/", nil)
		if vv != nil {
			req.Header["Accept-Encoding"] = vv
		}
		var got []string
		encodeRequestHeaders(req, true, Chromium, 1<<20, func(name, value string) {
			if name == "accept-encoding" {
				got = append(got, value)
			}
		})
		if want := append(slices.Clone(vv), "gzip"); !slices.Equal(got, want) {
			t.Errorf("accept-encoding %q, want %q", got, want)
		}
	}
}

func TestFrameScratchBufferLen(t *testing.T) {
	for _, c := range []struct{ contentLength, maxFrameSize, want int }{
		{-1, minMaxFrameSize, minMaxFrameSize - frameHeaderLen}, // A stream fills a TLS record with each DATA, like Chromium.
		{-1, 1 << 20, minMaxFrameSize - frameHeaderLen},
		{100, 1 << 20, 101},
		{1 << 20, minMaxFrameSize, minMaxFrameSize - frameHeaderLen},
		{1 << 20, 1 << 20, maxKnownLengthBuffer - frameHeaderLen},
	} {
		cs := &clientStream{reqBodyContentLength: int64(c.contentLength)}
		n := cs.frameScratchBufferLen(c.maxFrameSize)
		if n != c.want || bufPoolIndex(n) >= len(bufPools) {
			t.Errorf("length %d, max frame %d: got %d, want %d", c.contentLength, c.maxFrameSize, n, c.want)
		}
	}
}

func TestChromiumPriority(t *testing.T) {
	for header, weight := range map[string]uint8{"": 219, "v": 219, "u=1, i": 219, "u=0, i": 255, "u=4": 109, "u=5": 73, "u=7": 73, "u=9": 219} {
		if p := chromiumPriority(header); p != (PriorityParam{Exclusive: true, Weight: weight}) {
			t.Errorf("%q: got %+v, want weight %d", header, p, weight)
		}
	}
}

// A stream that starts while another is open is its sibling, so it does not take over the older one on servers that use the priorities.
func TestChromiumSiblings(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	tr := &Transport{Browser: Chromium, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return client, nil }}
	get := func() {
		req, _ := http.NewRequest("GET", "https://example.com/", nil)
		tr.RoundTrip(req)
	}
	go get()

	server.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, len(clientPreface))); err != nil {
		t.Fatal(err)
	}
	fr := NewFramer(server, server)
	fr.ReadMetaHeaders = hpack.NewDecoder(chromiumHeaderTableSize, nil)
	for want, started := (PriorityParam{Exclusive: true, Weight: 219}), false; ; {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		h, ok := f.(*MetaHeadersFrame)
		if !ok {
			continue
		}
		if h.Priority != want {
			t.Fatalf("stream %d: priority %+v, want %+v", h.StreamID, h.Priority, want)
		}
		if started {
			return
		}
		want, started = PriorityParam{Weight: 219}, true
		go get()
	}
}

// Data that is already on its way has to be enough for a second update, or only half of the window is used per round trip.
func TestChromiumUpdatesPerWindow(t *testing.T) {
	for _, window := range []int32{chromiumStreamWindow, chromiumConnWindow} {
		f := inflow{hold: chromiumHold(window)}
		f.init(window)
		updates := 0
		for got := int32(0); got+minMaxFrameSize <= window; got += minMaxFrameSize {
			f.take(minMaxFrameSize)
			if f.add(minMaxFrameSize) > 0 {
				updates++
			}
		}
		if updates != 2 {
			t.Errorf("window %d: %d updates, want 2", window, updates)
		}
	}
}

// A request waits for the dial of another one, but not longer than its own context.
func TestDialWaitHonorsContext(t *testing.T) {
	dialing, stop := make(chan struct{}), make(chan struct{})
	defer close(stop)
	tr := &Transport{DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
		close(dialing)
		<-stop
		return nil, io.ErrClosedPipe
	}}
	first, _ := http.NewRequest("GET", "https://example.com/", nil)
	go tr.RoundTrip(first)
	<-dialing
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	second, _ := http.NewRequestWithContext(ctx, "GET", "https://example.com/", nil)
	done := make(chan error, 1)
	go func() {
		_, err := tr.RoundTrip(second)
		done <- err
	}()
	select {
	case err := <-done:
		if err != context.DeadlineExceeded {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waits for the dial of the other request")
	}
}

// A window of the connection that is set in HTTP2 limits what is held for streams that nobody reads.
func TestChromiumConnectionWindowIsALimit(t *testing.T) {
	const limit = 1 << 20
	var sent atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for b := make([]byte, 16<<10); ; {
			if _, err := w.Write(b); err != nil {
				return
			}
			sent.Add(int64(len(b)))
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	tr := &Transport{Browser: Chromium, HTTP2: &http.HTTP2Config{MaxReceiveBufferPerConnection: limit}, TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig}
	defer tr.CloseIdleConnections()
	for range 4 {
		req, _ := http.NewRequest("GET", srv.URL, nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
	}
	time.Sleep(300 * time.Millisecond)
	if n := sent.Load(); n > 2*limit {
		t.Errorf("%d bytes are held, the window is %d", n, limit)
	}
}

// With a set window a stream that nobody reads must not take what the others give back.
func TestChromiumSetWindowKeepsMoving(t *testing.T) {
	const window = 1 << 20
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size := 600 << 10
		if r.URL.Path == "/read" {
			size = 8 << 20
		}
		w.Write(make([]byte, size))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	tr := &Transport{Browser: Chromium, HTTP2: &http.HTTP2Config{MaxReceiveBufferPerConnection: window}, TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, path := range []string{"/stalled", "/read"} {
		req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+path, nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if path == "/stalled" {
			time.Sleep(100 * time.Millisecond)
		} else if n, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(n, err)
		}
	}
}

func TestChromiumConnectionWindow(t *testing.T) {
	for set, want := range map[int]int32{0: chromiumConnWindow, -1: chromiumConnWindow, 32768: chromiumConnWindow, 1 << 20: 1 << 20, 1 << 30: 1 << 30} {
		conf := configFromTransport(&Transport{Browser: Chromium, HTTP2: &http.HTTP2Config{MaxReceiveBufferPerConnection: set}})
		if conf.MaxUploadBufferPerConnection != want || conf.refundOnArrival != (want == chromiumConnWindow) {
			t.Errorf("%d: window %d, refund on arrival %v", set, conf.MaxUploadBufferPerConnection, conf.refundOnArrival)
		}
	}
}

func TestChromiumPingAndSlowDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		tr := &Transport{Browser: Chromium, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return client, nil }}
		failed := make(chan error, 1)
		go func() {
			req, _ := http.NewRequest("GET", "https://example.com/", nil)
			resp, _ := tr.RoundTrip(req)
			go io.Copy(io.Discard, resp.Body)
			time.Sleep(100 * time.Second)
			req, _ = http.NewRequest("POST", "https://example.com/", strings.NewReader("upload"))
			_, err := tr.RoundTrip(req)
			failed <- err
		}()

		io.ReadFull(server, make([]byte, len(clientPreface)))
		fr := NewFramer(server, server)
		next := func() string {
			f, err := fr.ReadFrame()
			if err != nil {
				return err.Error()
			}
			switch f := f.(type) {
			case *WindowUpdateFrame:
				return fmt.Sprint("update ", f.StreamID, " ", f.Increment)
			case *PingFrame:
				return fmt.Sprint("ping ", f.Data)
			}
			return f.Header().Type.String()
		}
		var got []string
		for range 3 { // SETTINGS, WINDOW_UPDATE, HEADERS
			got = append(got, next())
		}
		fr.WriteSettings()
		got = append(got, next())                                                                      // the ACK
		fr.WriteHeaders(HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x88}, EndHeaders: true}) // :status 200
		fr.WriteData(1, false, []byte("sl"))
		time.Sleep(6 * time.Second)
		fr.WriteData(1, false, []byte("ow"))
		for range 5 { // both windows, then the second request after 94 seconds of silence
			got = append(got, next())
		}
		want := []string{"SETTINGS", "update 0 15663105", "HEADERS", "SETTINGS", "update 0 4", "update 1 4", "HEADERS", "ping [0 0 0 0 0 0 0 1]", "DATA"}
		if !slices.Equal(got, want) {
			t.Errorf("got  %q, want %q", got, want)
		}
		start := time.Now()
		if err := <-failed; err == nil || time.Since(start) != 10*time.Second {
			t.Error("without an answer the request ended after ", time.Since(start), " with ", err)
		}
	})
}
