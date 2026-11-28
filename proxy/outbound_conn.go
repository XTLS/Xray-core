package proxy

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/policy"
)

// WithOutboundPolicy applies the protocol's established-connection timeouts.
// The caller owns the returned endpoint independently of its dialing context.
func WithOutboundPolicy(conn net.Conn, timeouts policy.Timeout) net.Conn {
	endpoint := &outboundConn{Conn: conn, timeouts: timeouts}
	endpoint.timer = signal.CancelAfterInactivity(context.Background(), func() { endpoint.closeSocket() }, timeouts.ConnectionIdle)
	return endpoint
}

type outboundConn struct {
	net.Conn
	timeouts  policy.Timeout
	timer     *signal.ActivityTimer
	closeOnce sync.Once
	closeErr  error
}

func (c *outboundConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.timer.Update()
	}
	if errors.Is(err, io.EOF) {
		c.timer.SetTimeout(c.timeouts.UplinkOnly)
	}
	return n, err
}

func (c *outboundConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.timer.Update()
	}
	return n, err
}

func (c *outboundConn) Close() error {
	c.timer.SetTimeout(0)
	return c.closeSocket()
}

func (c *outboundConn) closeSocket() error {
	c.closeOnce.Do(func() { c.closeErr = c.Conn.Close() })
	return c.closeErr
}
