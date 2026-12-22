package websocket

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/gorilla/websocket"
)

func TestReadDataWithEOF(t *testing.T) {
	const prefix = "early data"
	first := bytes.Repeat([]byte("compressible first message"), 256)
	last := []byte("last message")
	want := bytes.Join([][]byte{[]byte(prefix), first, last}, nil)
	for _, compressed := range []bool{false, true} {
		for _, size := range []int{1, len(prefix), 4096} {
			for _, code := range []int{websocket.CloseNormalClosure, websocket.CloseNoStatusReceived, websocket.ClosePolicyViolation} {
				t.Run(fmt.Sprintf("compression=%t/buffer=%d/close=%d", compressed, size, code), func(t *testing.T) {
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						u := websocket.Upgrader{EnableCompression: compressed}
						c, err := u.Upgrade(w, r, nil)
						if err != nil {
							t.Error(err)
							return
						}
						defer c.Close()
						for _, p := range [][]byte{first, {}, last} {
							if err := c.WriteMessage(websocket.BinaryMessage, p); err != nil {
								t.Error(err)
								return
							}
						}
						if err := c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, ""), time.Now().Add(3*time.Second)); err != nil {
							t.Error(err)
						}
					}))
					defer server.Close()
					d := websocket.Dialer{EnableCompression: compressed, HandshakeTimeout: 3 * time.Second}
					ws, resp, err := d.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
					if err != nil {
						t.Fatal(err)
					}
					defer ws.Close()
					if negotiated := strings.Contains(resp.Header.Get("Sec-WebSocket-Extensions"), "permessage-deflate"); negotiated != compressed {
						t.Fatalf("compression negotiated = %t, want %t", negotiated, compressed)
					}
					c := NewConnection(ws, ws.RemoteAddr(), iotest.DataErrReader(strings.NewReader(prefix)), 0)
					if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
						t.Fatal(err)
					}
					var got bytes.Buffer
					buf := make([]byte, size)
					for {
						n, err := c.Read(buf)
						got.Write(buf[:n])
						if err != nil {
							if code == websocket.ClosePolicyViolation {
								if !websocket.IsCloseError(err, code) {
									t.Errorf("Read error = %v, want close code %d", err, code)
								}
							} else if err != io.EOF {
								t.Errorf("Read error = %v, want io.EOF", err)
							}
							break
						}
					}
					if !bytes.Equal(got.Bytes(), want) {
						t.Fatalf("received %d bytes, want %d in order", got.Len(), len(want))
					}
				})
			}
		}
	}
}
