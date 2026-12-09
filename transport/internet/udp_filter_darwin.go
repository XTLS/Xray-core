//go:build darwin

package internet

import (
	"encoding/binary"
	gonet "net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

var (
	ignoredIfMu     sync.Mutex
	ignoredIfCounts = map[int]int{}
	ignoredIfSnap   atomic.Pointer[[]int]
)

// IgnoreOutboundUDPFromInterface makes outbound UDP sockets opened by
// DefaultSystemDialer drop datagrams arriving on ifIndex. On Darwin,
// IP_BOUND_IF / IPV6_BOUND_IF do not block ingress from utun interfaces.
func IgnoreOutboundUDPFromInterface(ifIndex int) func() {
	if ifIndex <= 0 {
		return func() {}
	}
	updateIgnoredIf(ifIndex, 1)
	var once sync.Once
	return func() { once.Do(func() { updateIgnoredIf(ifIndex, -1) }) }
}

func updateIgnoredIf(ifIndex, delta int) {
	ignoredIfMu.Lock()
	defer ignoredIfMu.Unlock()
	if n := ignoredIfCounts[ifIndex] + delta; n > 0 {
		ignoredIfCounts[ifIndex] = n
	} else {
		delete(ignoredIfCounts, ifIndex)
	}
	if len(ignoredIfCounts) == 0 {
		ignoredIfSnap.Store(nil)
		return
	}
	ids := make([]int, 0, len(ignoredIfCounts))
	for id := range ignoredIfCounts {
		ids = append(ids, id)
	}
	ignoredIfSnap.Store(&ids)
}

func wrapOutboundUDPConn(conn net.PacketConn) net.PacketConn {
	if ignoredIfSnap.Load() == nil {
		return conn
	}
	uc, ok := conn.(*gonet.UDPConn)
	if !ok {
		return conn
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return conn
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		if unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1) != nil {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVPKTINFO, 1)
		}
	}); err != nil || sockErr != nil {
		return conn
	}
	return &filteredUDPConn{PacketConn: uc, uc: uc}
}

// filteredUDPConn wraps a Darwin *net.UDPConn as a net.PacketConn so all reads
// (including quic-go's basicConn) pass through ReadFrom and drop datagrams from
// registered TUN interfaces. SyscallConn and buffer setters are forwarded so
// quic-go keeps DF/PMTUD and socket buffer sizing without entering its OOB path.
type filteredUDPConn struct {
	net.PacketConn
	uc *gonet.UDPConn
}

func (c *filteredUDPConn) SyscallConn() (syscall.RawConn, error) { return c.uc.SyscallConn() }
func (c *filteredUDPConn) SetReadBuffer(bytes int) error         { return c.uc.SetReadBuffer(bytes) }

func (c *filteredUDPConn) SetWriteBuffer(bytes int) error { return c.uc.SetWriteBuffer(bytes) }

func (c *filteredUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var oob [128]byte
	for {
		n, oobn, _, addr, err := c.uc.ReadMsgUDP(p, oob[:])
		if err != nil {
			return 0, nil, err
		}
		if isIgnoredOOB(oob[:oobn]) {
			continue
		}
		return n, addr, nil
	}
}

func isIgnoredOOB(oob []byte) bool {
	snap := ignoredIfSnap.Load()
	if snap == nil {
		return false
	}
	const hdr = unix.SizeofCmsghdr
	for len(oob) >= hdr {
		n := int(binary.NativeEndian.Uint32(oob[0:4]))
		if n < hdr || n > len(oob) {
			return false
		}
		level := int(int32(binary.NativeEndian.Uint32(oob[4:8])))
		typ := int(int32(binary.NativeEndian.Uint32(oob[8:12])))
		data := oob[hdr:n]
		if level == unix.IPPROTO_IPV6 && typ == unix.IPV6_PKTINFO && len(data) >= 20 {
			return slices.Contains(*snap, int(binary.NativeEndian.Uint32(data[16:20])))
		}
		if level == unix.IPPROTO_IP && typ == unix.IP_PKTINFO && len(data) >= 12 {
			return slices.Contains(*snap, int(binary.NativeEndian.Uint32(data[0:4])))
		}
		step := (n + 3) &^ 3
		if step <= 0 || step > len(oob) {
			return false
		}
		oob = oob[step:]
	}
	return false
}
