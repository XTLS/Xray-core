package tsudoku

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"net"

	xnet "github.com/xtls/xray-core/common/net"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) keys() Keys {
	h := hmac.New(sha256.New, []byte(c.Password))
	h.Write([]byte("tsudoku-finalmask-up"))
	up := h.Sum(nil)
	h.Reset()
	h.Write([]byte("tsudoku-finalmask-down"))
	down := h.Sum(nil)
	return Keys{Up: up, Down: down}
}

func (c *Config) rate() float64 {
	if c.PaddingRate < 0 {
		return 0
	}
	if c.PaddingRate > 1 {
		return 1
	}
	return c.PaddingRate
}

func (c *Config) Check() error {
	if c.Password == "" {
		return errors.New("tsudoku: empty password")
	}
	return nil
}

func (c *Config) WrapConnClient(_ context.Context, conn net.Conn, dest *xnet.Destination, dialer *internet.MaskDialer) (net.Conn, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	return newTCPConn(conn, c, true)
}

func (c *Config) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	return newTCPConn(conn, c, false)
}

func (c *Config) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *xnet.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	return newUDPConn(conn, c, true)
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	return newUDPConn(conn, c, false)
}
