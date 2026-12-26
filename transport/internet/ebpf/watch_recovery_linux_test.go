//go:build linux

package ebpf

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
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
