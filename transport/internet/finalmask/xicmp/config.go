package xicmp

import (
	"context"
	"errors"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) HandleDial() {}

func (c *Config) HandleListen() {}

func (c *Config) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	if dest.Address.Family().IsDomain() && len(c.IPs) == 0 {
		return nil, errors.New("empty ip addresses")
	}
	return NewConnClient(dialer.Owner(), c, dest)
}

func (c *Config) WrapPacketConnServer(ctx context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConnServer(ctx, c)
}

type Config struct {
	DGRAM bool     `json:"dgram,omitempty"`
	IPs   []string `json:"ips,omitempty"`
}
