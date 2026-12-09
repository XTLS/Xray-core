package splithttp

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

const maxPendingResponses = 100

type H1Conn struct {
	pendingResponses int
	RespBufReader    *bufio.Reader
	net.Conn
}

func (c *H1Conn) drainAndClose(ctx context.Context, method string) {
	defer c.Close()
	if err := c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		errors.LogInfoInner(ctx, err, "failed to set upload response deadline")
		return
	}
	req := &http.Request{Method: method}
	for c.pendingResponses > 0 {
		resp, err := http.ReadResponse(c.RespBufReader, req)
		if err != nil {
			errors.LogInfoInner(ctx, err, "failed to read upload response")
			return
		}
		if resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			resp.Body.Close()
			continue
		}
		if resp.StatusCode != http.StatusOK {
			errors.LogInfo(ctx, "unexpected upload response status ", resp.Status)
			return
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil {
			errors.LogInfoInner(ctx, err, "failed to read upload response body")
			return
		}
		c.pendingResponses--
	}
}

func NewH1Conn(conn net.Conn) *H1Conn {
	return &H1Conn{
		RespBufReader: bufio.NewReader(conn),
		Conn:          conn,
	}
}
