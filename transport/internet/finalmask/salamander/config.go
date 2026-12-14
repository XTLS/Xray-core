package salamander

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func (c *Config) HeaderConn() {}

func (c *Config) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *net.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return NewSalamanderConnClient(c, conn)
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn, addr net.Addr, lc *finalmask.ListenConfig) (net.PacketConn, error) {
	return NewSalamanderConnServer(c, conn)
}

func (c *GeckoConfig) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *net.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return NewGeckoConnClient(c, conn)
}

func (c *GeckoConfig) WrapPacketConnServer(_ context.Context, conn net.PacketConn, addr net.Addr, lc *finalmask.ListenConfig) (net.PacketConn, error) {
	return NewGeckoConnServer(c, conn)
}
