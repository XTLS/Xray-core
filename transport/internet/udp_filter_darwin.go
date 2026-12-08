//go:build darwin

package internet

import (
	"encoding/binary"
	gonet "net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/ipv4"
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
	return &filteredUDPConn{
		UDPConn: uc,
		batch:   ipv4.NewPacketConn(uc),
	}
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
// and implements ReadBatch (for quic-go's batchConn fast path), dropping datagrams
// arriving on interfaces registered with IgnoreOutboundUDPFromInterface.
type filteredUDPConn struct {
	*gonet.UDPConn
	batch *ipv4.PacketConn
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

func (c *filteredUDPConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	if len(ms[0].OOB) >= filteredUDPOOBSize {
		for {
			n, err := c.batch.ReadBatch(ms[:1], flags)
			if err != nil || n == 0 {
				return n, err
			}
			if idx, ok := parsePktInfoIfIndex(ms[0].OOB[:ms[0].NN]); ok && isIgnoredUDPInputInterface(idx) {
				if flags&unix.MSG_PEEK != 0 {
					_, _ = c.batch.ReadBatch(ms[:1], flags&^unix.MSG_PEEK)
				}
				ms[0].N = 0
				ms[0].NN = 0
				ms[0].Flags = 0
				ms[0].Addr = nil
				continue
			}
			return n, nil
		}
	}
	var localOOB [filteredUDPOOBSize]byte
	origOOB := ms[0].OOB
	for {
		ms[0].OOB = localOOB[:]
		n, err := c.batch.ReadBatch(ms[:1], flags)
		ms[0].OOB = origOOB
		if err != nil || n == 0 {
			ms[0].NN = 0
			return n, err
		}
		if idx, ok := parsePktInfoIfIndex(localOOB[:ms[0].NN]); ok && isIgnoredUDPInputInterface(idx) {
			if flags&unix.MSG_PEEK != 0 {
				ms[0].OOB = localOOB[:]
				_, _ = c.batch.ReadBatch(ms[:1], flags&^unix.MSG_PEEK)
				ms[0].OOB = origOOB
			}
			ms[0].N = 0
			ms[0].NN = 0
			ms[0].Flags = 0
			ms[0].Addr = nil
			continue
		}
		copied := copy(origOOB, localOOB[:ms[0].NN])
		if len(origOOB) > 0 && copied < ms[0].NN {
			ms[0].Flags |= unix.MSG_CTRUNC
		}
		ms[0].NN = copied
		return n, nil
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
