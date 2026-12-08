package observatory

import (
	"strconv"
	"testing"
)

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

func TestIsProbeStatusAlive(t *testing.T) {
	for _, test := range []struct {
		statusCode int
		wantAlive  bool
	}{
		{199, false},
		{200, true},
		{204, true},
		{299, true},
		{300, false},
		{301, false},
		{302, false},
		{403, false},
		{404, false},
		{500, false},
	} {
		t.Run(strconv.Itoa(test.statusCode), func(t *testing.T) {
			if got := isProbeStatusAlive(test.statusCode); got != test.wantAlive {
				t.Fatalf("isProbeStatusAlive(%d) = %v, want %v", test.statusCode, got, test.wantAlive)
			}
		})
	}
}

func TestObserverUpdateStatusForDeadResult(t *testing.T) {
	observer := &Observer{
		status: []*OutboundStatus{
			{OutboundTag: "outbound", Alive: true, Delay: 42, LastSeenTime: 111},
		},
	}
	result := &ProbeResult{Alive: false, LastErrorReason: "unexpected status code: 403"}

	observer.updateStatusForResult("outbound", result)

	got := observer.status[0]
	if got.Alive {
		t.Fatal("expected dead result to set Alive to false")
	}
	if got.Delay != 99999999 {
		t.Fatalf("expected dead delay 99999999, got %d", got.Delay)
	}
	if got.LastErrorReason != result.LastErrorReason {
		t.Fatalf("expected LastErrorReason %q, got %q", result.LastErrorReason, got.LastErrorReason)
	}
	if got.LastSeenTime != 111 {
		t.Fatalf("expected LastSeenTime to remain 111, got %d", got.LastSeenTime)
	}
}
