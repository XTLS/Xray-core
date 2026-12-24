package http

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
)

// A malformed upstream response containing a bare '\n' before the real
// status line used to crash readResponseAndHandle100Continue: the first
// ReadSlice('\n') returns fewer than 4 bytes, and slicing
// ResponseHeader1xx[len(ResponseHeader1xx)-4:] panicked with a negative
// index instead of returning an error.
func TestReadResponseAndHandle100ContinueDoesNotPanicOnEarlyNewline(t *testing.T) {
	payload := "X\nHTTP/1.1 100 Continue\r\n\r\n" + strings.Repeat("A", 40)
	r := bufio.NewReader(bytes.NewReader([]byte(payload)))
	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Must not panic; a parse error for the garbage trailing bytes is fine.
	_, _ = readResponseAndHandle100Continue(r, req, io.Discard)
}

func TestReadResponseAndHandle100ContinueForwardsAndParsesFinalResponse(t *testing.T) {
	payload := "HTTP/1.1 100 Continue\r\n\r\n" +
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
	r := bufio.NewReader(iotest.OneByteReader(bytes.NewReader([]byte(payload))))
	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}

	var forwarded bytes.Buffer
	resp, err := readResponseAndHandle100Continue(r, req, &forwarded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if !strings.Contains(forwarded.String(), "100 Continue") {
		t.Fatalf("expected 1xx response to be forwarded, got %q", forwarded.String())
	}
}

type linkDispatcher struct {
	routing.Dispatcher
	link *buf.Link
}

func (d linkDispatcher) Dispatch(context.Context, net.Destination) (*buf.Link, error) {
	return d.link, nil
}

// goneClient accepts the first left bytes, then fails as a closed connection does.
type goneClient struct{ left int }

func (c *goneClient) Write(p []byte) (int, error) {
	if len(p) > c.left {
		n := c.left
		c.left = 0
		return n, io.ErrClosedPipe
	}
	c.left -= len(p)
	return len(p), nil
}

func TestPlainHTTPStopsWhenClientIsGone(t *testing.T) {
	body := strings.Repeat("x", 1<<20)
	length := "HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n" + body
	chunked := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n100000\r\n" + body + "\r\n0\r\n\r\n"

	for _, tc := range []struct {
		name, response string
		clientReads    int
	}{
		{"length", length, 64 << 10},
		{"chunked", chunked, 64 << 10},
		{"chunked, gone before the head", chunked, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, uplinkWriter := pipe.New(pipe.WithoutSizeLimit())
				downlinkReader, downlinkWriter := pipe.New(pipe.WithSizeLimit(16 << 10))

				sent := make(chan int, 1)
				go func() {
					n := 0
					for r := strings.NewReader(tc.response); r.Len() > 0; {
						b := buf.New()
						b.ReadFrom(r)
						size := int(b.Len())
						if downlinkWriter.WriteMultiBuffer(buf.MultiBuffer{b}) != nil {
							break
						}
						n += size
					}
					downlinkWriter.Close()
					sent <- n
				}()

				req, err := http.NewRequest("GET", "http://example.com/", nil)
				if err != nil {
					t.Fatal(err)
				}
				s := &Server{config: &ServerConfig{}}
				link := &buf.Link{Reader: downlinkReader, Writer: uplinkWriter}
				if err := s.handlePlainHTTP(t.Context(), req, &goneClient{left: tc.clientReads},
					net.TCPDestination(net.DomainAddress("example.com"), 80), linkDispatcher{link: link}); err == nil {
					t.Error("expected an error after the client is gone")
				}
				// What the pipe and the buffers on the way hold may still be read, not the rest.
				if n, limit := <-sent, tc.clientReads+64<<10; n > limit {
					t.Errorf("the origin sent %d bytes, want at most %d", n, limit)
				}
			})
		})
	}
}
