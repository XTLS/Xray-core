package tproxy

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	xnet "github.com/xtls/xray-core/common/net"
)

func TestSmallerEgressMTU(t *testing.T) {
	isolate(t)
	near, far := veth(t)
	out := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "out0", MTU: 1400}}
	if err := netlink.LinkAdd(out); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(out); err != nil {
		t.Fatal(err)
	}
	_, dst, _ := net.ParseCIDR("203.0.113.0/24")
	if err := netlink.RouteAdd(&netlink.Route{Dst: dst, LinkIndex: out.Index}); err != nil {
		t.Fatal(err)
	}
	l, _ := attachUDP(t, near, "127.0.0.1", xnet.Network_UDP)
	send := sender(t, far)
	for _, size := range []int{100, 1472} {
		send(near.Attrs().HardwareAddr.String(), "203.0.113.7:9999", strings.Repeat("x", size))
		_ = l.SetReadDeadline(time.Now().Add(time.Second))
		got, err := l.Read(make([]byte, 1500))
		if got != size || err != nil {
			t.Fatalf("payload %d: read %d bytes: %v", size, got, err)
		}
	}
}

func TestMarkedPacket(t *testing.T) {
	isolate(t)
	near, far := veth(t)
	l, a := attachUDP(t, near, "127.0.0.1", xnet.Network_UDP)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	for _, mark := range []int{42, 0} {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
			t.Fatal(err)
		}
		frame := udp4(near.Attrs().HardwareAddr, netip.MustParseAddrPort("203.0.113.7:9999"), strconv.Itoa(mark))
		if err := unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: far.Attrs().Index}); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.SetReadDeadline(time.Now().Add(time.Second))
	var buf [8]byte
	n, err := l.Read(buf[:])
	if err != nil || string(buf[:n]) != "0" {
		t.Fatalf("expected unmarked control, got %q: %v", buf[:n], err)
	}
	counts, err := a.Decisions()
	if err != nil || counts["skip_marked"] != 1 {
		t.Fatalf("decisions %v: %v", counts, err)
	}
}
