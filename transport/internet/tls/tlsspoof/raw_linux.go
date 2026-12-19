package tlsspoof

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

const PlatformSupported = true

const (
	// Values of enum { TCP_NO_QUEUE, TCP_RECV_QUEUE, TCP_SEND_QUEUE } from
	// include/net/tcp.h; not exported by golang.org/x/sys/unix.
	tcpRecvQueue = 1
	tcpSendQueue = 2
)

type linuxSpoofer struct {
	method      Method
	confirm     confirmConfig
	src         netip.AddrPort
	dst         netip.AddrPort
	rawFD       int
	rawSockAddr unix.Sockaddr
	sendNext    uint32
	receiveNext uint32
	timestamp   uint32
	ttl         uint8
}

func newRawSpoofer(conn net.Conn, method Method, confirm confirmConfig) (rawSpoofer, error) {
	tcpConn, src, dst, err := tcpEndpoints(conn)
	if err != nil {
		return nil, err
	}
	fd, sockaddr, err := openLinuxRawSocket(dst)
	if err != nil {
		return nil, err
	}
	spoofer := &linuxSpoofer{
		method:      method,
		confirm:     confirm,
		src:         src,
		dst:         dst,
		rawFD:       fd,
		rawSockAddr: sockaddr,
	}
	err = spoofer.loadSequenceNumbers(tcpConn)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return spoofer, nil
}

func openLinuxRawSocket(dst netip.AddrPort) (int, unix.Sockaddr, error) {
	if dst.Addr().Is4() {
		return openIPv4RawSocket(dst)
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_TCP)
	if err != nil {
		return -1, nil, func(err error, m string) error { return err }(err, "open AF_INET6 SOCK_RAW")
	}
	err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1)
	if err != nil {
		unix.Close(fd)
		return -1, nil, func(err error, m string) error { return err }(err, "set IPV6_HDRINCL")
	}
	// Linux raw IPv6 sockets interpret sin6_port as a nexthdr protocol number
	// (see raw(7)); any value other than 0 or the socket's IPPROTO_TCP causes
	// sendto to fail with EINVAL. The destination is already encoded in the
	// user-supplied IPv6 header under IPV6_HDRINCL.
	sockaddr := &unix.SockaddrInet6{Addr: dst.Addr().As16()}
	return fd, sockaddr, nil
}

// loadSequenceNumbers puts the socket briefly into TCP_REPAIR mode to read
// snd_nxt and rcv_nxt from the kernel. TCP_REPAIR requires CAP_NET_ADMIN;
// callers must run as root or grant both CAP_NET_RAW and CAP_NET_ADMIN.
//
// If the TCP_REPAIR_OFF revert fails, the socket would stay in TCP_REPAIR
// state and subsequent Write() calls would silently buffer instead of sending.
// Surface that error so callers can abort.
func (s *linuxSpoofer) loadSequenceNumbers(tcpConn *net.TCPConn) error {
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return err
	}
	var ctrlErr error
	err = rawConn.Control(func(raw uintptr) {
		fd := int(raw)

		if s.src.Addr().Is4() {
			if ttl, ttlErr := unix.GetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL); ttlErr == nil && ttl > 0 {
				s.ttl = uint8(ttl)
			}
		} else {
			if hops, hopErr := unix.GetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS); hopErr == nil && hops > 0 {
				s.ttl = uint8(hops)
			}
		}

		if s.method == MethodWrongTimestamp {
			timestamp, tsErr := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_TIMESTAMP)
			if tsErr != nil {
				ctrlErr = fmt.Errorf("tls_spoof: read timestamp: %w", tsErr)
				return
			}
			s.timestamp = uint32(timestamp)
		}

		ctrlErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_ON)
		if ctrlErr != nil {
			ctrlErr = fmt.Errorf("tls_spoof: enter TCP_REPAIR (need CAP_NET_ADMIN): %w", ctrlErr)
			return
		}
		defer func() {
			offErr := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF)
			if offErr != nil {
				offErr = fmt.Errorf("tls_spoof: leave TCP_REPAIR: %w", offErr)
				if ctrlErr == nil {
					ctrlErr = offErr
				} else {
					ctrlErr = fmt.Errorf("%v; also %w", ctrlErr, offErr)
				}
			}
		}()

		ctrlErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, tcpSendQueue)
		if ctrlErr != nil {
			ctrlErr = fmt.Errorf("tls_spoof: select TCP_SEND_QUEUE: %w", ctrlErr)
			return
		}
		sendSequence, seqErr := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ)
		if seqErr != nil {
			ctrlErr = fmt.Errorf("tls_spoof: read send queue sequence: %w", seqErr)
			return
		}
		ctrlErr = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, tcpRecvQueue)
		if ctrlErr != nil {
			ctrlErr = fmt.Errorf("tls_spoof: select TCP_RECV_QUEUE: %w", ctrlErr)
			return
		}
		receiveSequence, seqErr := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ)
		if seqErr != nil {
			ctrlErr = fmt.Errorf("tls_spoof: read recv queue sequence: %w", seqErr)
			return
		}
		s.sendNext = uint32(sendSequence)
		s.receiveNext = uint32(receiveSequence)
	})
	if err != nil {
		return err
	}
	return ctrlErr
}

func (s *linuxSpoofer) Inject(payload []byte) error {
	// kernel sets DF for tcp because of pmtu discovery
	ipInfo := ipHeaderInfo{ttl: s.ttl, df: s.src.Addr().Is4()}
	frame, err := buildSpoofFrame(s.method, s.src, s.dst, s.sendNext, s.receiveNext, s.timestamp, ipInfo, nil, payload)
	if err != nil {
		return err
	}
	err = unix.Sendto(s.rawFD, frame, 0, s.rawSockAddr)
	if err != nil {
		return func(err error, m string) error { return err }(err, "sendto raw socket")
	}
	return nil
}

// ConfirmDrop reads the dup ack from same raw socket we inject on, it also
// receives inbound tcp, see raw(7).
// IPv6 raw socket doesn't give us the ip header so v6 is not supported yet, fwiw nobody asked
func (s *linuxSpoofer) ConfirmDrop(timeout time.Duration) (bool, bool, error) {
	if !s.confirm.enabled {
		return false, true, nil
	}
	if !s.src.Addr().Is4() {
		return false, false, nil
	}
	deadline := time.Now().Add(timeout)
	buf := make([]byte, IPv4MinimumSize+60+TCPMinimumSize+40)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false, true, nil
		}
		tv := unix.NsecToTimeval(remaining.Nanoseconds())
		if err := unix.SetsockoptTimeval(s.rawFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return false, true, func(err error, m string) error { return err }(err, "set SO_RCVTIMEO")
		}
		n, _, err := unix.Recvfrom(s.rawFD, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				return false, true, nil // timed out waiting for the dup ACK
			}
			return false, true, func(err error, m string) error { return err }(err, "recvfrom raw socket")
		}
		pkt := buf[:n]
		if !inboundTCPMatchesFlow(pkt, false, s.dst, s.src) {
			continue
		}
		if matchInboundDupAck(pkt, false, s.receiveNext, s.sendNext) {
			return true, true, nil
		}
	}
}

func (s *linuxSpoofer) Close() error {
	if s.rawFD < 0 {
		return nil
	}
	err := unix.Close(s.rawFD)
	s.rawFD = -1
	return err
}
