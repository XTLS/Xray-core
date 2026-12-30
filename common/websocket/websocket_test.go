package websocket

import (
	"bufio"
	"bytes"
	"compress/flate"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func TestEcho(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r, "")
		if err != nil {
			t.Error(err)
			return
		}
		buf.Copy(buf.NewReader(c), c)
		c.Close()
	}))
	defer s.Close()
	for _, userAgent := range []string{"Chrome/159.0.0.0", "Firefox/162.0"} {
		conn, err := net.Dial("tcp", s.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c, err := Client(t.Context(), conn, "/", http.Header{"Host": {"example.com"}, "User-Agent": {userAgent}})
		if err != nil {
			t.Fatal(err)
		}
		for _, size := range []int{0, 1, 7, 125, 126, 1001, 65535, 65536, 200000} {
			want := bytes.Repeat([]byte("0123456"), size/7+1)[:size]
			go c.Write(want)
			got := make([]byte, size)
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%d bytes: %v", size, err)
			}
		}
		c.Ping()
		c.writeFrame(opClose, nil, 0)
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Error("after closing: ", err)
		}
		c.Close()
	}
}

func TestRequest(t *testing.T) {
	header := http.Header{"X-B": {"1\r\n"}, "X-A": {"2"}, "Host": {"example.com"}, "Sec-Websocket-Key": {"key"}, "Origin": {""}}
	want := "GET //a?b HTTP/1.1\r\nHost: example.com\r\nX-A: 2\r\nX-B: 1\r\nSec-WebSocket-Key: key\r\n\r\n"
	if got := string(request("//a?b", header, chromiumOrder)); got != want {
		t.Error(got)
	}
}

func TestCompressedMessages(t *testing.T) {
	client, server := net.Pipe()
	c := &Conn{Conn: client, reader: bufio.NewReader(client), client: true}
	text := strings.Repeat("the second message refers to the first one. ", 3000)
	go func() {
		var b bytes.Buffer
		w, _ := flate.NewWriter(&b, flate.BestCompression)
		for range 2 {
			b.Reset()
			io.WriteString(w, text)
			w.Flush()
			p := bytes.TrimSuffix(b.Bytes(), []byte{0, 0, 0xff, 0xff})
			server.Write([]byte{rsv1Bit | opText, 1, p[0]}) // in two frames
			server.Write(append([]byte{finBit | opContinuation, 126, byte((len(p) - 1) >> 8), byte(len(p) - 1)}, p[1:]...))
		}
		server.Write([]byte{rsv1Bit | opText, 2, 3, 0, finBit | opContinuation, 1, 0}) // goes on after a final block
		server.Write([]byte{finBit | opBinary, 5, 'p', 'l', 'a', 'i', 'n'})
	}()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 2*len(text)+5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != text+text+"plain" {
		t.Error(err)
	}
}
