package http2

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func TestConnectIgnoresContentLength(t *testing.T) {
	tr, _ := firefoxAgainst(t, func(fr *Framer) {
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if h, ok := f.(*HeadersFrame); ok {
				var b bytes.Buffer
				enc := hpack.NewEncoder(&b)
				enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				enc.WriteField(hpack.HeaderField{Name: "content-length", Value: "0"})
				fr.WriteHeaders(HeadersFrameParam{StreamID: h.StreamID, BlockFragment: b.Bytes(), EndHeaders: true})
				fr.WriteData(h.StreamID, true, []byte("hello"))
			}
		}
	})
	req, _ := http.NewRequest("CONNECT", "https://example.com:443", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "hello" {
		t.Fatalf("got %q, %v", body, err)
	}
}

func TestErrorSaysWhyConnectionFailed(t *testing.T) {
	client, server := net.Pipe()
	tr := &Transport{Browser: Chromium, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return client, nil }}
	go func() {
		io.ReadFull(server, make([]byte, len(clientPreface)))
		fr := NewFramer(nil, server)
		fr.ReadFrame() // SETTINGS
		fr.ReadFrame() // WINDOW_UPDATE
		server.Close()
	}()
	req, _ := http.NewRequest("CONNECT", "https://example.com/", nil)
	req.Header[":protocol"] = []string{"connect-ip"} // waits for the SETTINGS of the server
	if _, err := tr.RoundTrip(req); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
}
