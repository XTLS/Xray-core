package finalmask

import (
	"context"

	"github.com/xtls/xray-core/common/net"
)

const (
	UDPSize = 4096
)

type Dialer struct {
	OwnerCtx context.Context
	Source   net.Addr
	DialTCP  func(context.Context, net.Destination) (net.Conn, error)
	DialUDP  func(context.Context, net.Destination) (net.PacketConn, net.Addr, error)
}

func (d *Dialer) Owner() context.Context {
	if d == nil {
		return nil
	}
	return d.OwnerCtx
}

// WithOwnerCancel derives a connection context that preserves values from dialCtx,
// detaches from dialCtx cancellation, and cancels when ownerCtx is done or cancel is called.
func WithOwnerCancel(ownerCtx, dialCtx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(dialCtx))
	if ownerCtx == nil {
		return ctx, cancel
	}
	stop := context.AfterFunc(ownerCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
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
