package splithttp

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// newH1StatusServer answers every HTTP/1.1 request with the given status code
// and keeps the connection alive.
func newH1StatusServer(t *testing.T, status int) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	t.Cleanup(func() { listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				for {
					req, err := http.ReadRequest(reader)
					if err != nil {
						return
					}
					io.Copy(io.Discard, req.Body)
					req.Body.Close()
					resp := &http.Response{
						StatusCode:    status,
						ProtoMajor:    1,
						ProtoMinor:    1,
						ContentLength: 0,
						Body:          http.NoBody,
					}
					if resp.Write(conn) != nil {
						return
					}
				}
			}()
		}
	}()

	return listener.Addr().String()
}

func newH1DialerClient(addr string) *DefaultDialerClient {
	return &DefaultDialerClient{
		transportConfig: &Config{Path: "/sh"},
		httpVersion:     "1.1",
		uploadRawPool:   &sync.Pool{},
		dialUploadConn: func(ctx context.Context) (net.Conn, error) {
			return net.Dial("tcp", addr)
		},
	}
}

func postOneByte(c *DefaultDialerClient, addr string, seq string) error {
	return c.PostPacket(context.Background(), "http://"+addr+"/sh/session/"+seq, "session", seq, buf.MultiBuffer{buf.New()})
}

func TestPostPacketH1ReadsResponses(t *testing.T) {
	addr := newH1StatusServer(t, http.StatusOK)
	client := newH1DialerClient(addr)

	for i := range 100 {
		if err := postOneByte(client, addr, "0"); err != nil {
			t.Fatalf("post %d: %v", i, err)
		}
	}

	if conn, ok := client.uploadRawPool.Get().(*H1Conn); ok {
		if conn.UnreadedResponsesCount != 1 {
			t.Fatalf("pooled connection has %d unread responses, expected 1", conn.UnreadedResponsesCount)
		}
		conn.Close()
	}
}

func TestPostPacketH1ReportsErrorStatus(t *testing.T) {
	addr := newH1StatusServer(t, http.StatusInternalServerError)
	client := newH1DialerClient(addr)

	// The first POST on a connection returns before its response is read, so
	// the error status is reported by the next POST that reuses the connection.
	for range 10 {
		if err := postOneByte(client, addr, "0"); err != nil {
			return
		}
	}
	t.Fatal("error status of HTTP/1.1 upload responses was never reported")
}
