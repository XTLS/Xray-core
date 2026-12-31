package http2

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

type countWrites struct {
	net.Conn
	sizes chan int
}

func (c countWrites) Write(b []byte) (int, error) {
	c.sizes <- len(b)
	return c.Conn.Write(b)
}

// The frames are those of Safari 27.3 on macOS for a POST of a fetch() with cache: "no-store".
func TestSafariFrames(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	sizes := make(chan int, 100)
	tr := &Transport{Browser: Safari, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
		return countWrites{client, sizes}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body, w := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://example.com/x?y", body)
	req.ContentLength = 2 * safariPiece
	for _, k := range []string{
		"Cache-Control", "Sec-Fetch-Site", "Accept-Language", "User-Agent", "Priority", "Sec-Fetch-Dest", "Pragma", "Accept", "Referer",
		"Origin", "Sec-Fetch-Mode",
	} {
		req.Header[k] = []string{"v"}
	}
	go tr.RoundTrip(req)

	server.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, len(clientPreface))); err != nil {
		t.Fatal(err)
	}
	fr := NewFramer(server, server)
	fr.ReadMetaHeaders = hpack.NewDecoder(initialHeaderTableSize, nil)
	read := func() Frame {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	var settings []Setting
	read().(*SettingsFrame).ForeachSetting(func(s Setting) error { settings = append(settings, s); return nil })
	if want := []Setting{{2, 0}, {3, 100}, {4, 2097152}, {9, 1}}; !slices.Equal(settings, want) {
		t.Error("settings ", settings, ", want ", want)
	}
	if f := read().(*WindowUpdateFrame); f.StreamID != 0 || f.Increment != 10420225 {
		t.Error("connection window ", f)
	}
	h := read().(*MetaHeadersFrame)
	if h.StreamID != 1 || h.HasPriority() {
		t.Error("stream ", h.StreamID, " priority ", h.Priority)
	}
	var names []string
	for _, f := range h.Fields {
		names = append(names, f.Name)
	}
	if got, want := strings.Join(names, " "), ":method :scheme :authority :path accept origin pragma sec-fetch-site content-length sec-fetch-mode user-agent "+
		"referer sec-fetch-dest cache-control accept-language priority accept-encoding"; got != want {
		t.Errorf("headers %s, want %s", got, want)
	}

	go func() {
		fr.WriteSettings(Setting{SettingMaxFrameSize, 1 << 20}, Setting{SettingInitialWindowSize, 1 << 20})
		fr.WriteWindowUpdate(0, 1<<20)
		fr.WritePing(false, [8]byte{})
	}()
	for _, ok := read().(*PingFrame); !ok; _, ok = read().(*PingFrame) { // Once it is answered there is room for a piece
	}
	go func() {
		for range 8 { // XDRIVE gives it by 16 KiB
			w.Write(make([]byte, safariPiece/8))
		}
	}()
	var data []uint32
	for len(data) < 9 {
		data = append(data, read().(*DataFrame).Length)
	}
	if want := append(slices.Repeat([]uint32{16374}, 8), 80); !slices.Equal(data, want) {
		t.Error("DATA of ", data)
	}
	var last int
	for len(sizes) > 0 {
		last = <-sizes
	}
	if last != safariPiece+9*frameHeaderLen { // Eight full TLS records and a small one
		t.Error("a write of ", last)
	}
	go cancel()
	if f := read().(*RSTStreamFrame); f.ErrCode != ErrCodeNo {
		t.Error("reset with ", f.ErrCode)
	}
}
