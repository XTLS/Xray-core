package observatory

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestProbeSelectedTags(t *testing.T) {
	requested := []string{"proxy-a", "proxy-a", "direct", "missing", "proxy-b"}
	selected := []string{"proxy-a", "proxy-a-extra", "proxy-b"}
	var got []string
	err := ProbeSelected(t.Context(), t.Context(), requested, selected, func(_ context.Context, tags []string) {
		got = append(got, tags...)
	})
	if err != nil || !slices.Equal(got, []string{"proxy-a", "proxy-b"}) {
		t.Fatalf("expected one probe per matching tag, got %q, %v", got, err)
	}
}

func TestProbeSelectedCancellation(t *testing.T) {
	tags := []string{"proxy-c"}
	for _, canceled := range []string{"request", "instance"} {
		t.Run(canceled, func(t *testing.T) {
			request, cancelRequest := context.WithCancel(t.Context())
			defer cancelRequest()
			instance, closeInstance := context.WithCancel(t.Context())
			defer closeInstance()
			err := ProbeSelected(request, instance, tags, tags, func(ctx context.Context, _ []string) {
				if canceled == "request" {
					cancelRequest()
				} else {
					closeInstance()
				}
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
					t.Fatal("pending probes were not canceled")
				}
			})
			if err != context.Canceled {
				t.Fatalf("expected cancellation, got %v", err)
			}
		})
	}
}

func TestObservationDuringProbe(t *testing.T) {
	o := new(Observer)
	o.updateStatusForResult("proxy-c", &ProbeResult{Alive: true, Delay: 12})
	before, err := o.GetObservation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	o.updateStatusForResult("proxy-c", &ProbeResult{LastErrorReason: "failed"})
	after, err := o.GetObservation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	old := before.(*ObservationResult).Status[0]
	current := after.(*ObservationResult).Status[0]
	if !old.Alive || old.Delay != 12 || current.Alive || current.LastErrorReason != "failed" ||
		current.LastSeenTime == 0 || current.LastSeenTime != old.LastSeenTime {
		t.Fatalf("inconsistent snapshots: before %v, after %v", old, current)
	}
}

func TestObserverUpdateStatusPrunesStaleOutbounds(t *testing.T) {
	observer := &Observer{
		status: []*OutboundStatus{
			{
				OutboundTag:     "keep",
				Alive:           true,
				Delay:           42,
				LastErrorReason: "",
				LastSeenTime:    111,
				LastTryTime:     222,
			},
			{
				OutboundTag:     "drop",
				Alive:           false,
				Delay:           99999999,
				LastErrorReason: "probe failed",
				LastSeenTime:    333,
				LastTryTime:     444,
			},
		},
	}

	observer.clearRemovedOutbounds([]string{"keep"})

	if len(observer.status) != 1 {
		t.Fatalf("expected 1 status after pruning, got %d", len(observer.status))
	}

	got := observer.status[0]
	if got.OutboundTag != "keep" {
		t.Fatalf("expected remaining status for keep, got %q", got.OutboundTag)
	}
	if !got.Alive {
		t.Fatal("expected remaining status to preserve Alive field")
	}
	if got.Delay != 42 {
		t.Fatalf("expected remaining status to preserve Delay, got %d", got.Delay)
	}
	if got.LastSeenTime != 111 {
		t.Fatalf("expected remaining status to preserve LastSeenTime, got %d", got.LastSeenTime)
	}
	if got.LastTryTime != 222 {
		t.Fatalf("expected remaining status to preserve LastTryTime, got %d", got.LastTryTime)
	}
}

func TestObserverUpdateStatusClearsWhenNoOutboundsRemain(t *testing.T) {
	observer := &Observer{
		status: []*OutboundStatus{
			{OutboundTag: "drop-1"},
			{OutboundTag: "drop-2"},
		},
	}

	observer.clearRemovedOutbounds(nil)

	if len(observer.status) != 0 {
		t.Fatalf("expected all statuses to be removed, got %d", len(observer.status))
	}
}
