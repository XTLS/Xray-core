package custom

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *TCPConfig) WrapConnClient(_ context.Context, conn net.Conn, dest *net.Destination, dialer *internet.MaskDialer) (net.Conn, error) {
	return NewConnClientTCP(c, conn)
}

func (c *TCPConfig) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return NewConnServerTCP(c, conn)
}

func (c *UDPConfig) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewConnClientUDP(c, conn)
}

func (c *UDPConfig) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConnServerUDP(c, conn)
}

func (c *UDPStandaloneConfig) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewConnClientUDPStandalone(c, conn)
}

func (c *UDPStandaloneConfig) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConnServerUDPStandalone(c, conn)
}
