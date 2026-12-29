package udpbuffer

import (
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// SO_MEMINFO returns SK_MEMINFO_RMEM_ALLOC as its first word.
// Never defer the next batch without evidence of spare receive space.
// SyscallConn protects the fd against close and reuse.
func receiveSpace(c *net.UDPConn) (used, size int, ok bool) {
	if c == nil {
		return
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	err = raw.Control(func(fd uintptr) {
		var e error
		size, e = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		if e != nil || size < 1<<20 {
			return
		}
		used, e = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MEMINFO)
		ok = e == nil && used >= 0
	})
	return used, size, ok && err == nil
}
