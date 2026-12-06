//go:build !linux && !freebsd && !darwin && !openbsd

package internet

import (
	"github.com/xtls/xray-core/common/net"
)

func retrieveOriginalDest(oob []byte) net.Destination {
	return net.Destination{}
}

func readUDPMsg(conn *net.UDPConn, payload []byte, oob []byte) (int, int, int, *net.UDPAddr, error) {
	nBytes, addr, err := conn.ReadFromUDP(payload)
	return nBytes, 0, 0, addr, err
}
