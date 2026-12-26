//go:build linux

package tproxy

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	xnet "github.com/xtls/xray-core/common/net"
)

func isolate(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	// Leave the thread locked so it exits with its network namespace.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	// Run serially because route references are process-wide.
	rar.mu.Lock()
	rar.rc = 0
	rar.mu.Unlock()
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	// bpf_fib_lookup reports FWD_DISABLED without it.
	err = os.WriteFile(
		"/proc/sys/net/ipv4/conf/all/forwarding", []byte("1"), 0o644,
	)
	if err != nil {
		t.Fatal(err)
	}
}

// veth pairs a routed host at 198.18.0.1/24 with a LAN-side frame sender.
func veth(t *testing.T) (near, far netlink.Link) {
	t.Helper()
	la := netlink.NewLinkAttrs()
	la.Name = "xraytest0"
	err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: "xraytest1"})
	if err != nil {
		t.Fatal(err)
	}
	up := func(name string) netlink.Link {
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	near, far = up("xraytest0"), up("xraytest1")
	addr, err := netlink.ParseAddr("198.18.0.1/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(near, addr); err != nil {
		t.Fatal(err)
	}
	err = netlink.RouteAdd(&netlink.Route{
		LinkIndex: near.Attrs().Index,
		Gw:        net.IPv4(198, 18, 0, 2),
	})
	if err != nil {
		t.Fatal(err)
	}
	return near, far
}

// udp4 is an Ethernet frame to mac with UDP from 192.0.2.1:5000 to dst.
func udp4(mac net.HardwareAddr, dst netip.AddrPort, payload string) []byte {
	b := make([]byte, 14+20+8+len(payload))
	copy(b, mac)
	binary.BigEndian.PutUint16(b[12:], unix.ETH_P_IP)
	ip := b[14:]
	ip[0] = 0x45 // version 4, 20-byte header
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	ip[8] = 64 // TTL
	ip[9] = unix.IPPROTO_UDP
	copy(ip[12:], []byte{192, 0, 2, 1})
	copy(ip[16:], dst.Addr().AsSlice())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp, 5000)
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	return b
}

func attachUDP(
	t *testing.T, near netlink.Link, listen string, networks ...xnet.Network,
) (*net.UDPConn, *Attachment) {
	t.Helper()
	l, err := net.ListenUDP(
		"udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(
			netip.MustParseAddr(listen), 0,
		)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	a, err := Attach(
		near.Attrs().Index, l.LocalAddr().(*net.UDPAddr).AddrPort(), networks,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return l, a
}

func sender(t *testing.T, far netlink.Link) func(mac, dst, payload string) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	to := &unix.SockaddrLinklayer{Ifindex: far.Attrs().Index}
	return func(mac, dst, payload string) {
		hw, err := net.ParseMAC(mac)
		if err != nil {
			t.Fatal(err)
		}
		frame := udp4(hw, netip.MustParseAddrPort(dst), payload)
		if err := unix.Sendto(fd, frame, 0, to); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRulePorts checks that interception respects port-based policy rules.
func TestRulePorts(t *testing.T) {
	isolate(t)
	near, far := veth(t)
	l, a := attachUDP(t, near, "0.0.0.0", xnet.Network_UDP)
	write := sender(t, far)

	rule := netlink.NewRule()
	rule.Priority = 1
	rule.IPProto = unix.IPPROTO_UDP
	rule.Dport = netlink.NewRulePortRange(9999, 9999)
	rule.Type = unix.RTN_UNREACHABLE
	if err := netlink.RuleAdd(rule); err != nil {
		t.Fatal(err)
	}

	mac := near.Attrs().HardwareAddr.String()
	write(mac, "203.0.113.7:9999", "refused")
	write(mac, "203.0.113.7:9998", "forwarded")

	buf := make([]byte, 64)
	_ = l.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := l.Read(buf)
	if err != nil {
		t.Fatal("the forwarded packet did not arrive:", err)
	}
	if got := string(buf[:n]); got != "forwarded" {
		t.Fatalf("%q reached xray", got)
	}
	_ = l.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := l.Read(buf); err == nil {
		t.Fatalf("%q reached xray", buf[:n])
	}

	d, err := a.Decisions()
	if err != nil {
		t.Fatal(err)
	}
	t.Log("decisions:", d)
	for f, want := range map[string]uint64{
		"to_xray_udp": 1, "skip_local_or_no_route": 1,
	} {
		if d[f] != want {
			t.Errorf("%s = %d, want %d", f, d[f], want)
		}
	}
}
