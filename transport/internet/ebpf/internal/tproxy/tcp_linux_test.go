package tproxy

import (
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	xnet "github.com/xtls/xray-core/common/net"
)

// TestTCP6 forwards a real handshake and data from a client namespace.
// Only the router has a listener. The original destination is never bound.
func TestTCP6(t *testing.T) {
	isolate(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	near, far := veth(t)
	check(os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0o644))
	addAddr := func(dev netlink.Link, cidr string) {
		t.Helper()
		addr, err := netlink.ParseAddr(cidr)
		check(err)
		addr.Flags = unix.IFA_F_NODAD
		check(netlink.AddrAdd(dev, addr))
	}
	addAddr(near, "2001:db8:1::1/64")
	_, dst, err := net.ParseCIDR("2001:db8:2::/64")
	check(err)
	check(netlink.RouteAdd(&netlink.Route{LinkIndex: near.Attrs().Index, Dst: dst}))
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var optErr error
		if err := c.Control(func(fd uintptr) {
			optErr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
		}); err != nil {
			return err
		}
		return optErr
	}}
	l, err := lc.Listen(t.Context(), "tcp6", "[::1]:0")
	check(err)
	defer l.Close()
	a, err := Attach(near.Attrs().Index, l.Addr().(*net.TCPAddr).AddrPort(), []xnet.Network{xnet.Network_TCP})
	check(err)
	defer a.Close()

	// Keep the router's sockets and TCX link in their original namespace.
	router, err := os.Open("/proc/thread-self/ns/net")
	check(err)
	defer router.Close()
	check(unix.Unshare(unix.CLONE_NEWNET))
	client, err := os.Open("/proc/thread-self/ns/net")
	check(err)
	defer client.Close()
	check(unix.Setns(int(router.Fd()), unix.CLONE_NEWNET))
	check(netlink.LinkSetNsFd(far, int(client.Fd())))
	check(unix.Setns(int(client.Fd()), unix.CLONE_NEWNET))
	defer func() { check(unix.Setns(int(router.Fd()), unix.CLONE_NEWNET)) }()
	peer, err := netlink.LinkByName(far.Attrs().Name)
	check(err)
	check(netlink.LinkSetUp(peer))
	addAddr(peer, "2001:db8:1::2/64")
	check(netlink.RouteAdd(&netlink.Route{LinkIndex: peer.Attrs().Index, Dst: dst, Gw: net.ParseIP("2001:db8:1::1")}))

	const target = "[2001:db8:2::7]:443"
	deadline := time.Now().Add(3 * time.Second)
	c, err := net.DialTimeout("tcp6", target, time.Until(deadline))
	check(err)
	defer c.Close()
	check(c.SetDeadline(deadline))
	check(l.(*net.TCPListener).SetDeadline(deadline))
	accepted, err := l.Accept()
	check(err)
	defer accepted.Close()
	check(accepted.SetDeadline(deadline))
	if got := accepted.LocalAddr().String(); got != target {
		t.Fatalf("destination %s, want %s", got, target)
	}
	_, err = c.Write([]byte("hello"))
	check(err)
	var buf [5]byte
	_, err = io.ReadFull(accepted, buf[:])
	check(err)
	if string(buf[:]) != "hello" {
		t.Fatalf("got %q", buf)
	}
}
