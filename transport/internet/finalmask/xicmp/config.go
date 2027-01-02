package xicmp

import (
	"context"
	"errors"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) HandleDial() {}

func (c *Config) HandleListen() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	if len(c.IPs) == 0 {
		if dest == nil || dest.Address == nil {
			return nil, errors.New("empty ip addresses")
		}
		if dest.Address.Family().IsDomain() {
			ip, err := dialer.Resolve(ctx, *dest)
			if err != nil {
				return nil, err
			}
			addr := net.IPAddress(ip)
			if addr == nil {
				return nil, errors.New("empty ip addresses")
			}
			resolved := *dest
			resolved.Address = addr
			dest = &resolved
		}
	}
	return NewConnClient(dialer.Owner(), c, dest)
}

func (c *Config) WrapPacketConnServer(ctx context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConnServer(ctx, c)
}
