package realm

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewConnClient(ctx, dialer.Owner(), c, conn)
}

func (c *Config) WrapPacketConnServer(ctx context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConnServer(ctx, c, conn)
}
