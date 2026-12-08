//go:build !darwin

package internet

import (
	"context"

	"github.com/xtls/xray-core/common/net"
)

// IgnoreOutboundUDPFromInterface is a no-op outside Darwin.
func IgnoreOutboundUDPFromInterface(ifIndex int) func() {
	return func() {}
}

func outboundUDPNetwork(_ context.Context, srcAddr net.Addr, _ *net.UDPAddr) string {
	return srcAddr.Network()
}

func wrapOutboundUDPConn(conn net.PacketConn) net.PacketConn {
	return conn
}
