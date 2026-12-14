package http2

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

func TestChromiumFirstFrames(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	tr := &Transport{Chromium: true, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return client, nil }}
	go func() {
		req, _ := http.NewRequest("POST", "https://example.com/x?y", bytes.NewReader(make([]byte, 10)))
		for _, k := range []string{"Priority", "Referer", "Sec-CH-UA", "Accept", "User-Agent", "Pragma", "X-Own", "Sec-CH-UA-Platform"} {
			req.Header[k] = []string{"v"}
		}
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
	if want := (PriorityParam{Exclusive: true, Weight: 219}); h.Priority != want {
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
	tr := &Transport{Chromium: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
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
