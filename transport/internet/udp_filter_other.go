//go:build !darwin

package internet

import "github.com/xtls/xray-core/common/net"

// IgnoreOutboundUDPFromInterface is a no-op outside Darwin.
func IgnoreOutboundUDPFromInterface(ifIndex int) func() {
	return func() {}
}

func wrapOutboundUDPConn(conn net.PacketConn) net.PacketConn {
	return conn
}
