package xdns

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewClient(ctx, c, dialer)
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewServer(c, conn)
}
