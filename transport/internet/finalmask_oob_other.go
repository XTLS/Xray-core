//go:build !(linux || darwin || freebsd)

package internet

import (
	"context"
	"syscall"

	"github.com/xtls/xray-core/common/net"
)

type rawBufferPacketConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(bytes int) error
	SetWriteBuffer(bytes int) error
}

type rawHeaderManagerConn struct {
	*headerManagerConn
	raw rawBufferPacketConn
}

func newHeaderManagerConn(ctx context.Context, conn net.PacketConn, sizes []int, conns []net.PacketConn) net.PacketConn {
	base := newBaseHeaderManagerConn(ctx, conn, sizes, conns)
	if raw, ok := conn.(rawBufferPacketConn); ok {
		return &rawHeaderManagerConn{
			headerManagerConn: base,
			raw:               raw,
		}
	}
	return base
}

func (c *rawHeaderManagerConn) SyscallConn() (syscall.RawConn, error) {
	return c.raw.SyscallConn()
}

func (c *rawHeaderManagerConn) SetReadBuffer(bytes int) error {
	return c.raw.SetReadBuffer(bytes)
}

func (c *rawHeaderManagerConn) SetWriteBuffer(bytes int) error {
	return c.raw.SetWriteBuffer(bytes)
}
