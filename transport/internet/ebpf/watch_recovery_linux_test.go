//go:build linux

package ebpf

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	bpflink "github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/transport/internet/ebpf/internal/tproxy"
)

func TestSignalCoalesces(t *testing.T) {
	w := &Watcher{kick: signal.NewNotifier()}
	for range 20 {
		w.kick.Signal()
	}
	if n := len(w.kick.Wait()); n != 1 {
		t.Fatalf("20 signals queued %d kicks, want 1", n)
	}
	<-w.kick.Wait()
	w.kick.Signal()
	if n := len(w.kick.Wait()); n != 1 {
		t.Fatalf("signal after draining queued %d kicks, want 1", n)
	}
}

func TestSubscriptionErrorSignals(t *testing.T) {
	w := &Watcher{kick: signal.NewNotifier()}
	w.subscriptionError(t.Context(), "test", fmt.Errorf("notification lost"))
	if len(w.kick.Wait()) != 1 {
		t.Fatal("live subscription error did not request reconciliation")
	}
	<-w.kick.Wait()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w.subscriptionError(ctx, "test", fmt.Errorf("socket closed"))
	if len(w.kick.Wait()) != 0 {
		t.Fatal("shutdown error requested reconciliation")
	}
}

func TestWatchRejectsInvalidOptions(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*WatchOptions)
	}{
		{"no patterns", func(o *WatchOptions) { o.Patterns = nil }},
		{"port zero", func(o *WatchOptions) {
			o.ListenOn = netip.MustParseAddrPort("0.0.0.0:0")
		}},
		{"no networks", func(o *WatchOptions) { o.Networks = nil }},
		{"negative interval", func(o *WatchOptions) { o.SyncInterval = -time.Second }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := WatchOptions{
				Patterns: []string{"xray-no-such-interface"},
				ListenOn: netip.MustParseAddrPort("0.0.0.0:12345"),
				Networks: []net.Network{net.Network_TCP},
			}
			tt.edit(&opts)
			w, err := Watch(t.Context(), opts)
			if w != nil {
				_ = w.Close()
			}
			if err == nil {
				t.Fatal("Watch accepted invalid options")
			}
			if want := opts.Check().Error(); err.Error() != want {
				t.Fatalf("Watch error = %q, want validation error %q", err, want)
			}
		})
	}
}

func TestSubscriptionRestarts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &Watcher{kick: signal.NewNotifier()}
	attempts := make(chan context.Context, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		calls := 0
		w.watchSubscription(ctx, "test", func(attempt context.Context) error {
			calls++
			attempts <- attempt
			if calls == 1 {
				return fmt.Errorf("subscription lost")
			}
			<-attempt.Done()
			return attempt.Err()
		})
	}()

	var previous context.Context
	for range 2 {
		select {
		case attempt := <-attempts:
			if previous != nil && previous.Err() == nil {
				t.Fatal("failed subscription's context was not canceled")
			}
			previous = attempt
		case <-time.After(3 * time.Second):
			t.Fatal("subscription was not restarted")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("subscription did not stop after cancellation")
	}
}

func TestSubscriptionRetryStops(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &Watcher{kick: signal.NewNotifier()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.watchSubscription(ctx, "test", func(context.Context) error {
			return fmt.Errorf("subscription unavailable")
		})
	}()
	select {
	case <-w.kick.Wait():
	case <-time.After(time.Second):
		t.Fatal("subscription failure did not request reconciliation")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("subscription retry ignored cancellation")
	}
}

// The subprocess puts every Go thread in the same isolated network namespace.
func TestWatcherRecovery(t *testing.T) {
	const key = "XRAY_TEST_WATCHER_RECOVERY"
	mode := os.Getenv(key)
	if mode == "" {
		if os.Geteuid() != 0 {
			t.Skip("needs root and network namespace/eBPF capabilities")
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range []string{"events", "ticker", "list-error", "reuse"} {
			t.Run(m, func(t *testing.T) {
				cmd := exec.CommandContext(t.Context(), exe,
					"-test.run=^TestWatcherRecovery$", "-test.v", "-test.timeout=20s")
				cmd.Env = append(os.Environ(), key+"="+m)
				cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
				out, err := cmd.CombinedOutput()
				t.Logf("%s", out)
				if err != nil {
					t.Fatal(err)
				}
			})
		}
		return
	}
	if mode != "events" && mode != "ticker" && mode != "list-error" && mode != "reuse" {
		t.Fatalf("unknown recovery mode %q", mode)
	}

	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "xraytest0"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	opts := WatchOptions{
		Patterns: []string{"xraytest0"},
		ListenOn: netip.MustParseAddrPort("0.0.0.0:12345"),
		Networks: []net.Network{net.Network_TCP, net.Network_UDP},
		// Event recovery cannot accidentally pass via the periodic ticker.
		SyncInterval: time.Hour,
	}
	var w *Watcher
	if mode == "events" {
		w, err = Watch(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		// Deliberately start no subscribers: only the ticker can repair state.
		ctx, cancel := context.WithCancel(t.Context())
		opts.SyncInterval = 25 * time.Millisecond
		w = &Watcher{
			cancel: cancel, opts: opts, links: netlink.LinkList, attach: attach,
			attachments: make(map[int]attachment),
			kick:        signal.NewNotifier(),
		}
		if err := w.sync(ctx); err != nil {
			cancel()
			_ = w.close()
			t.Fatal(err)
		}
		if mode == "reuse" {
			defer w.Close()
			index := link.Index
			if err := netlink.LinkDel(link); err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkAdd(link); err != nil {
				t.Fatal(err)
			}
			if err := w.sync(ctx); err != nil {
				t.Fatal(err)
			}
			q, err := bpflink.QueryPrograms(bpflink.QueryOptions{Target: index, Attach: ebpf.AttachTCXIngress})
			if err != nil || len(q.Programs) != 1 {
				t.Fatalf("replacement TCX programs: %v, %v", q, err)
			}
			return
		}
		if mode == "list-error" {
			w.links = func() ([]netlink.Link, error) {
				return nil, netlink.ErrDumpInterrupted
			}
		}
		w.wg.Go(func() { w.run(ctx) })
	}
	t.Cleanup(func() { closeWatcherWithin(t, w) })

	for round := range 2 {
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			for _, resource := range []string{"rule", "route"} {
				start := time.Now()
				if resource == "rule" {
					err = netlink.RuleDel(recoveryRule(family))
				} else {
					err = netlink.RouteDel(recoveryRoute(family))
				}
				if err != nil {
					t.Fatal(err)
				}
				deadline := start.Add(time.Second)
				for !recoveryPresent(t, family, resource) {
					if time.Now().After(deadline) {
						t.Fatalf("%s family %d %s not repaired within 1s", mode, family, resource)
					}
					time.Sleep(5 * time.Millisecond)
				}
				t.Logf("round %d family %d %s repaired in %s", round, family, resource, time.Since(start))
			}
		}
	}

	// The raw rule socket is idle here; Close must interrupt its Receive.
	closeWatcherWithin(t, w)
	closeWatcherWithin(t, w)
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		for _, resource := range []string{"rule", "route"} {
			if recoveryPresent(t, family, resource) {
				t.Fatalf("family %d %s survived Close", family, resource)
			}
		}
	}
}

func closeWatcherWithin(t *testing.T, w *Watcher) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- w.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not finish within 1s")
	}
}

func recoveryRule(family int) *netlink.Rule {
	r := netlink.NewRule()
	r.Family = family
	r.Mark = tproxy.Mark
	r.Table = tproxy.Table
	r.Priority = tproxy.RulePriority
	return r
}

func recoveryRoute(family int) *netlink.Route {
	r := &netlink.Route{
		LinkIndex: 1, Table: tproxy.Table, Type: unix.RTN_LOCAL,
		Scope: netlink.SCOPE_HOST,
	}
	prefix := "0.0.0.0/0"
	if family == netlink.FAMILY_V6 {
		prefix = "::/0"
		r.Scope = netlink.SCOPE_UNIVERSE
	}
	_, r.Dst, _ = net.ParseCIDR(prefix)
	return r
}

func recoveryPresent(t *testing.T, family int, resource string) bool {
	t.Helper()
	if resource == "rule" {
		rules, err := netlink.RuleList(family)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if r.Mark == tproxy.Mark && r.Table == tproxy.Table && r.Priority == tproxy.RulePriority {
				return true
			}
		}
		return false
	}
	routes, err := netlink.RouteListFiltered(family, recoveryRoute(family),
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST|netlink.RT_FILTER_TYPE|
			netlink.RT_FILTER_SCOPE|netlink.RT_FILTER_OIF)
	if err != nil {
		t.Fatal(err)
	}
	return len(routes) > 0
}
