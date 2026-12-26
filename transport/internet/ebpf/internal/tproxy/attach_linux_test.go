//go:build linux

package tproxy

import (
	"net/netip"
	"os"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/xtls/xray-core/common/net"
)

var both = []net.Network{net.Network_TCP, net.Network_UDP}

// rules counts the IPv4 rules for Mark and Table.
func rules(t *testing.T) int {
	t.Helper()
	list, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range list {
		if r.Table == Table && r.Mark == Mark {
			n++
		}
	}
	return n
}

func dummy(t *testing.T) int {
	t.Helper()
	la := netlink.NewLinkAttrs()
	la.Name = "xraytest0"
	d := &netlink.Dummy{LinkAttrs: la}
	if err := netlink.LinkAdd(d); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(d) })
	l, err := netlink.LinkByName(la.Name)
	if err != nil {
		t.Fatal(err)
	}
	return l.Attrs().Index
}

func tAttach(t *testing.T, index int) *Attachment {
	t.Helper()
	s, err := Attach(index, netip.MustParseAddrPort("0.0.0.0:12345"), both)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSharedRule(t *testing.T) {
	isolate(t)
	index := dummy(t)

	a := tAttach(t, index)
	b := tAttach(t, index)
	if n := rules(t); n != 1 {
		t.Fatalf("two attached: %d rules, want 1", n)
	}

	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if n := rules(t); n != 1 {
		t.Fatalf(
			"one of two closed: %d rules, want 1 (the other still needs it)",
			n,
		)
	}

	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if n := rules(t); n != 0 {
		t.Fatalf("both closed: %d rules, want 0", n)
	}
}

// TestAddFails makes the IPv6 route fail after the IPv4 rule is added.
func TestAddFails(t *testing.T) {
	isolate(t)
	index := dummy(t)
	const lo6 = "/proc/sys/net/ipv6/conf/lo/disable_ipv6"
	if err := os.WriteFile(lo6, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}

	s, err := Attach(index, netip.MustParseAddrPort("0.0.0.0:12345"), both)
	if err == nil {
		_ = s.Close()
		t.Fatal("Attach worked with IPv6 off on lo, want an error")
	} else {
		t.Log("expected error:", err)
	}
	if n := rules(t); n != 0 {
		t.Fatalf("after a failed Attach: %d rules, want 0", n)
	}

	if err := os.WriteFile(lo6, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := tAttach(t, index)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if n := rules(t); n != 0 {
		t.Fatalf(
			"attach+close after a failed Attach: %d rules, want 0 (count is off)",
			n,
		)
	}
}

func TestDecisionNames(t *testing.T) {
	seen := map[string]bool{}
	for k, name := range decisionNames {
		if name == "" || seen[name] {
			t.Errorf("decision %d: name %q is empty or taken", k, name)
		}
		seen[name] = true
	}
}
