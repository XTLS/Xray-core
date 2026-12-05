//go:build linux || darwin || freebsd

package tlsspoof

import (
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// readSocketTTL returns 0 on error, caller uses defaultTTL then
func readSocketTTL(tcpConn *net.TCPConn, isV4 bool) uint8 {
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return 0
	}
	var ttl uint8
	_ = raw.Control(func(fd uintptr) {
		if isV4 {
			if v, e := unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL); e == nil && v > 0 {
				ttl = uint8(v)
			}
			return
		}
		if v, e := unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS); e == nil && v > 0 {
			ttl = uint8(v)
		}
	})
	return ttl
}

func openIPv4RawSocket(dst netip.AddrPort) (int, unix.Sockaddr, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_TCP)
	if err != nil {
		return -1, nil, func(err error, m string) error { return err }(err, "open AF_INET SOCK_RAW")
	}
	err = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1)
	if err != nil {
		unix.Close(fd)
		return -1, nil, func(err error, m string) error { return err }(err, "set IP_HDRINCL")
	}
	sockaddr := &unix.SockaddrInet4{Port: int(dst.Port())}
	sockaddr.Addr = dst.Addr().As4()
	return fd, sockaddr, nil
}
