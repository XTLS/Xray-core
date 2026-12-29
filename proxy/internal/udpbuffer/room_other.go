//go:build !linux

package udpbuffer

import "github.com/xtls/xray-core/common/net"

func receiveSpace(*net.UDPConn) (int, int, bool) { return 0, 0, false }
