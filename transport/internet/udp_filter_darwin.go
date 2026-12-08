//go:build darwin

package internet

import (
	"context"
	"encoding/binary"
	gonet "net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"golang.org/x/sys/unix"
)

var (
	ignoredUDPInputMu     sync.Mutex
	ignoredUDPInputCounts = make(map[int]int)
	ignoredUDPInputSnap   atomic.Pointer[[]int]
)

// IgnoreOutboundUDPFromInterface makes outbound UDP sockets opened by
// DefaultSystemDialer drop packets received from interface ifIndex. On Darwin,
// IP_BOUND_IF / IPV6_BOUND_IF constrain egress routing without blocking ingress
// from utun interfaces, so a wildcard outbound UDP socket that shares a port
// with a closed local client can otherwise receive packets written back to utun
// and loop forever.
//
// The returned function undoes this registration and is safe to call multiple
// times.
func IgnoreOutboundUDPFromInterface(ifIndex int) func() {
	if ifIndex <= 0 {
		return func() {}
	}

	ignoredUDPInputMu.Lock()
	ignoredUDPInputCounts[ifIndex]++
	updateIgnoredUDPInputSnapshotLocked()
	ignoredUDPInputMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			ignoredUDPInputMu.Lock()
			if n := ignoredUDPInputCounts[ifIndex]; n <= 1 {
				delete(ignoredUDPInputCounts, ifIndex)
			} else {
				ignoredUDPInputCounts[ifIndex] = n - 1
			}
			updateIgnoredUDPInputSnapshotLocked()
			ignoredUDPInputMu.Unlock()
		})
	}
}

func updateIgnoredUDPInputSnapshotLocked() {
	if len(ignoredUDPInputCounts) == 0 {
		ignoredUDPInputSnap.Store(nil)
		return
	}
	indices := make([]int, 0, len(ignoredUDPInputCounts))
	for idx := range ignoredUDPInputCounts {
		indices = append(indices, idx)
	}
	ignoredUDPInputSnap.Store(&indices)
}

func hasIgnoredUDPInputInterfaces() bool {
	snap := ignoredUDPInputSnap.Load()
	return snap != nil && len(*snap) > 0
}

func isIgnoredUDPInputInterface(ifIndex int) bool {
	if ifIndex <= 0 {
		return false
	}
	snap := ignoredUDPInputSnap.Load()
	if snap == nil {
		return false
	}
	for _, idx := range *snap {
		if idx == ifIndex {
			return true
		}
	}
	return false
}

// outboundUDPNetwork selects the ListenPacket network for outbound UDP sockets
// on Darwin. An IPv4 TUN UDP flow can only ever communicate with IPv4 peers;
// binding it as "udp4" instead of dual-stack "udp" prevents XNU from assigning
// an ephemeral port on a wildcard udp46 socket that is already held by a live
// local udp4 0.0.0.0:port socket.
func outboundUDPNetwork(ctx context.Context, srcAddr net.Addr, destAddr *net.UDPAddr) string {
	if destAddr != nil && destAddr.IP.To4() != nil {
		if udpSrc, ok := srcAddr.(*net.UDPAddr); ok && udpSrc.IP.Equal(gonet.IPv4zero) {
			if inbound := session.InboundFromContext(ctx); inbound != nil &&
				inbound.Name == "tun" &&
				inbound.Source.Address != nil &&
				inbound.Source.Address.Family().IsIPv4() {
				return "udp4"
			}
		}
	}
	return srcAddr.Network()
}

func wrapOutboundUDPConn(conn net.PacketConn) net.PacketConn {
	if !hasIgnoredUDPInputInterfaces() {
		return conn
	}
	uc, ok := conn.(*gonet.UDPConn)
	if !ok {
		return conn
	}
	if err := enablePktInfo(uc); err != nil {
		return conn
	}
	return &filteredUDPConn{UDPConn: uc}
}

func enablePktInfo(uc *gonet.UDPConn) error {
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1); err == nil {
			return
		}
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVPKTINFO, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

// filteredUDPConn embeds *net.UDPConn (preserving syscall.Conn / OOBCapablePacketConn)
// and drops datagrams arriving on interfaces registered with
// IgnoreOutboundUDPFromInterface.
type filteredUDPConn struct {
	*gonet.UDPConn
}

const filteredUDPOOBSize = 128

func (c *filteredUDPConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFromUDP(p)
	return n, err
}

func (c *filteredUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.ReadFromUDP(p)
	if err != nil {
		return 0, nil, err
	}
	return n, addr, nil
}

func (c *filteredUDPConn) ReadFromUDP(p []byte) (int, *net.UDPAddr, error) {
	var oob [filteredUDPOOBSize]byte
	for {
		n, oobn, _, addr, err := c.UDPConn.ReadMsgUDP(p, oob[:])
		if err != nil {
			return 0, nil, err
		}
		if idx, ok := parsePktInfoIfIndex(oob[:oobn]); ok && isIgnoredUDPInputInterface(idx) {
			continue
		}
		return n, addr, nil
	}
}

func (c *filteredUDPConn) ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error) {
	var oob [filteredUDPOOBSize]byte
	for {
		n, oobn, _, addr, err := c.UDPConn.ReadMsgUDPAddrPort(p, oob[:])
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		if idx, ok := parsePktInfoIfIndex(oob[:oobn]); ok && isIgnoredUDPInputInterface(idx) {
			continue
		}
		return n, addr, nil
	}
}

func (c *filteredUDPConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	if len(oob) >= filteredUDPOOBSize {
		for {
			n, oobn, flags, addr, err := c.UDPConn.ReadMsgUDP(b, oob)
			if err != nil {
				return 0, 0, 0, nil, err
			}
			if idx, ok := parsePktInfoIfIndex(oob[:oobn]); ok && isIgnoredUDPInputInterface(idx) {
				continue
			}
			return n, oobn, flags, addr, nil
		}
	}
	var localOOB [filteredUDPOOBSize]byte
	for {
		n, oobn, flags, addr, err := c.UDPConn.ReadMsgUDP(b, localOOB[:])
		if err != nil {
			return 0, 0, 0, nil, err
		}
		if idx, ok := parsePktInfoIfIndex(localOOB[:oobn]); ok && isIgnoredUDPInputInterface(idx) {
			continue
		}
		copied := copy(oob, localOOB[:oobn])
		if len(oob) > 0 && copied < oobn {
			flags |= unix.MSG_CTRUNC
		}
		return n, copied, flags, addr, nil
	}
}

func (c *filteredUDPConn) ReadMsgUDPAddrPort(b, oob []byte) (int, int, int, netip.AddrPort, error) {
	if len(oob) >= filteredUDPOOBSize {
		for {
			n, oobn, flags, addr, err := c.UDPConn.ReadMsgUDPAddrPort(b, oob)
			if err != nil {
				return 0, 0, 0, netip.AddrPort{}, err
			}
			if idx, ok := parsePktInfoIfIndex(oob[:oobn]); ok && isIgnoredUDPInputInterface(idx) {
				continue
			}
			return n, oobn, flags, addr, nil
		}
	}
	var localOOB [filteredUDPOOBSize]byte
	for {
		n, oobn, flags, addr, err := c.UDPConn.ReadMsgUDPAddrPort(b, localOOB[:])
		if err != nil {
			return 0, 0, 0, netip.AddrPort{}, err
		}
		if idx, ok := parsePktInfoIfIndex(localOOB[:oobn]); ok && isIgnoredUDPInputInterface(idx) {
			continue
		}
		copied := copy(oob, localOOB[:oobn])
		if len(oob) > 0 && copied < oobn {
			flags |= unix.MSG_CTRUNC
		}
		return n, copied, flags, addr, nil
	}
}

// parsePktInfoIfIndex extracts the receiving interface index from Darwin
// IP_PKTINFO or IPV6_PKTINFO control messages without allocating.
func parsePktInfoIfIndex(oob []byte) (int, bool) {
	const hdrSize = unix.SizeofCmsghdr
	for len(oob) >= hdrSize {
		cmsgLen := int(binary.NativeEndian.Uint32(oob[0:4]))
		if cmsgLen < hdrSize || cmsgLen > len(oob) {
			return 0, false
		}
		level := int(int32(binary.NativeEndian.Uint32(oob[4:8])))
		typ := int(int32(binary.NativeEndian.Uint32(oob[8:12])))
		data := oob[hdrSize:cmsgLen]
		if level == unix.IPPROTO_IPV6 && typ == unix.IPV6_PKTINFO && len(data) >= 20 {
			return int(binary.NativeEndian.Uint32(data[16:20])), true
		}
		if level == unix.IPPROTO_IP && typ == unix.IP_PKTINFO && len(data) >= 12 {
			return int(binary.NativeEndian.Uint32(data[0:4])), true
		}
		// Darwin aligns control messages to 4 bytes on both 32- and 64-bit targets.
		step := (cmsgLen + 3) &^ 3
		if step <= 0 || step > len(oob) {
			return 0, false
		}
		oob = oob[step:]
	}
	return 0, false
}
