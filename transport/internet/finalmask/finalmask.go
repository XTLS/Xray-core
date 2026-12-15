package finalmask

import (
	"context"

	"github.com/xtls/xray-core/common/net"
)

const (
	UDPSize = 4096
)

type Dialer struct {
	Source  net.Addr
	DialTCP func(context.Context, net.Destination) (net.Conn, error)
	DialUDP func(context.Context, net.Destination) (net.PacketConn, net.Addr, error)
}

type TCPMask interface {
	WrapConnClient(context.Context, net.Conn, *net.Destination, *Dialer) (net.Conn, error)
	WrapConnServer(context.Context, net.Conn) (net.Conn, error)
}

type UDPMask interface {
	WrapPacketConnClient(context.Context, net.PacketConn, *net.Destination, *Dialer) (net.PacketConn, error)
	WrapPacketConnServer(context.Context, net.PacketConn) (net.PacketConn, error)
}

type TcpMaskConn interface {
	RawConn() net.Conn
	Splice() bool
}

func UnwrapTcpMask(conn net.Conn) net.Conn {
	for {
		if v, ok := conn.(TcpMaskConn); ok {
			if !v.Splice() {
				return conn
			}
			conn = v.RawConn()
		} else {
			return conn
		}
	}
}
