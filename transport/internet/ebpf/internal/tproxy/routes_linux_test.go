//go:build linux

package tproxy

import (
	"os"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func wantEnsure(t *testing.T, changed bool) {
	t.Helper()
	got, err := Ensure()
	if err != nil {
		t.Fatal(err)
	}
	if got != changed {
		t.Fatalf("Ensure changed = %v, want %v", got, changed)
	}
}

func wantRoutes(t *testing.T, present bool) {
	t.Helper()
	for _, f := range families {
		got, err := f.routePresent()
		if err != nil {
			t.Fatal(err)
		}
		if got != present {
			t.Fatalf("%s route present = %v, want %v", f, got, present)
		}
	}
}

func TestEnsureInactive(t *testing.T) {
	isolate(t)
	wantEnsure(t, false)
	if n := rules(t); n != 0 {
		t.Fatalf("inactive Ensure installed %d rules", n)
	}
	wantRoutes(t, false)
}

func TestEnsureRepairs(t *testing.T) {
	isolate(t)
	a := tAttach(t, dummy(t))
	t.Cleanup(func() {
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	})

	// Includes IPv6's kernel-normalized scope: healthy syncs must stay quiet.
	wantEnsure(t, false)
	wantRoutes(t, true)
	for _, f := range families {
		for _, resource := range []string{"rule", "route"} {
			t.Logf("repair %s %s twice", f, resource)
			for range 2 {
				var err error
				if resource == "rule" {
					err = netlink.RuleDel(f.rule())
				} else {
					err = netlink.RouteDel(f.route())
				}
				if err != nil {
					t.Fatal(err)
				}
				wantEnsure(t, true)
				wantRoutes(t, true)
				wantEnsure(t, false)
			}
		}
	}
}

func TestEnsureLeavesHealthyRoutesUntouched(t *testing.T) {
	isolate(t)
	a := tAttach(t, dummy(t))
	t.Cleanup(func() {
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, f := range families {
		route := f.route()
		route.Protocol = unix.RTPROT_STATIC
		if err := netlink.RouteReplace(route); err != nil {
			t.Fatal(err)
		}
	}

	wantEnsure(t, false)
	for _, f := range families {
		routes, err := netlink.RouteListFiltered(int(f), f.route(),
			netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST|netlink.RT_FILTER_TYPE)
		if err != nil {
			t.Fatal(err)
		}
		if len(routes) != 1 || routes[0].Protocol != unix.RTPROT_STATIC {
			t.Fatalf("%s healthy route was replaced: %+v", f, routes)
		}
	}
}

func TestEnsureDoesNotAcquireReference(t *testing.T) {
	isolate(t)
	a := tAttach(t, dummy(t))
	for range 3 {
		wantEnsure(t, false)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if n := rules(t); n != 0 {
		t.Fatalf("last attachment closed: %d rules remain", n)
	}
	wantRoutes(t, false)
	wantEnsure(t, false)
	wantRoutes(t, false)
}

func TestEnsurePreservesPartialRepair(t *testing.T) {
	isolate(t)
	a := tAttach(t, dummy(t))
	t.Cleanup(func() {
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	})
	const lo6 = "/proc/sys/net/ipv6/conf/lo/disable_ipv6"
	t.Cleanup(func() {
		if err := os.WriteFile(lo6, []byte("0"), 0o644); err != nil {
			t.Error(err)
		}
	})
	if err := os.WriteFile(lo6, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	v4 := family(netlink.FAMILY_V4)
	if err := netlink.RuleDel(v4.rule()); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteDel(v4.route()); err != nil {
		t.Fatal(err)
	}
	changed, err := Ensure()
	if err == nil || !changed {
		t.Fatalf("Ensure = (%v, %v), want partial repair and an error", changed, err)
	}
	if n := rules(t); n != 1 {
		t.Fatalf("IPv6 failure removed the repaired IPv4 rule: count %d", n)
	}
	present, err := v4.routePresent()
	if err != nil || !present {
		t.Fatalf("IPv6 failure removed the repaired IPv4 route: (%v, %v)", present, err)
	}
	if err := os.WriteFile(lo6, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	wantEnsure(t, true)
	wantEnsure(t, false)
}

func TestRoutePresentRejectsUnrelatedRoute(t *testing.T) {
	isolate(t)
	for _, f := range families {
		r := f.route()
		prefix := "192.0.2.0/24"
		if f == netlink.FAMILY_V6 {
			prefix = "2001:db8::/32"
		}
		addr, err := netlink.ParseAddr(prefix)
		if err != nil {
			t.Fatal(err)
		}
		r.Dst = addr.IPNet
		if err := netlink.RouteAdd(r); err != nil {
			t.Fatal(err)
		}
		present, err := f.routePresent()
		if err != nil || present {
			t.Fatalf("%s subnet route mistaken for default: (%v, %v)", f, present, err)
		}
		if err := netlink.RouteDel(r); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFailedFinalCleanup(t *testing.T) {
	isolate(t)
	for _, retry := range []bool{false, true} {
		r := routesAndRules{remove: func() error { return unix.EINTR }}
		if err := r.add(); err != nil {
			t.Fatal(err)
		}
		if err := r.delete(); err != unix.EINTR || r.rc != 0 {
			t.Fatalf("failed removal: rc=%d err=%v", r.rc, err)
		}
		r.remove = del
		if retry {
			if _, err := r.ensure(); err != nil {
				t.Fatal(err)
			}
			wantRoutes(t, false)
		}
		if err := r.add(); err != nil {
			t.Fatal(err)
		}
		if err := r.retryCleanup(); err != nil {
			t.Fatal(err)
		}
		wantRoutes(t, true)
		if err := r.delete(); err != nil {
			t.Fatal(err)
		}
		wantRoutes(t, false)
	}
}
