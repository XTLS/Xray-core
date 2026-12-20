package merge

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	defaultDelayMs  = 30
	defaultMaxBytes = 16384
)

var _ internet.TCPMask = (*Config)(nil)

func (c *Config) WrapConnClient(_ context.Context, conn net.Conn, _ *net.Destination, _ *internet.MaskDialer) (net.Conn, error) {
	delayMs := c.DelayMs
	if delayMs <= 0 {
		delayMs = defaultDelayMs
	}
	maxBytes := int(c.MaxBytes)
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	return newMergeConn(conn, int(c.Times), maxBytes, time.Duration(delayMs)*time.Millisecond), nil
}

func (c *Config) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	// Merge only shapes the client->server (outbound) write side; a server leaves it as is.
	return conn, nil
}
