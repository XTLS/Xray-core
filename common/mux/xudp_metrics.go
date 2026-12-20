package mux

import (
	"errors"
	"io"
	"maps"
	"sync"
	"sync/atomic"
)

var xudpEvents struct {
	created, reused, writeFailed, conflict, expired, noID atomic.Uint64
}

// XUDPEvents snapshots process totals for UDP mux sessions. Events can
// overlap: a failed handoff can be followed by a fresh dispatch.
func XUDPEvents() map[string]uint64 {
	return map[string]uint64{
		"dispatched":   xudpEvents.created.Load(),
		"reused":       xudpEvents.reused.Load(),
		"reuse_failed": xudpEvents.writeFailed.Load(),
		"conflict":     xudpEvents.conflict.Load(),
		"no_id":        xudpEvents.noID.Load(),
		"expired":      xudpEvents.expired.Load(),
	}
}

// Handoff buckets are separate marginal counts, not a Cartesian product.
// The initial group describes the old link and may differ from the new target.
type Handoff struct {
	Group, Result, Dimension, Value string
}

var handoffs = struct {
	sync.Mutex
	values map[Handoff]uint64
}{values: make(map[Handoff]uint64)}

func XUDPHandoffs() map[Handoff]uint64 {
	handoffs.Lock()
	defer handoffs.Unlock()
	return maps.Clone(handoffs.values)
}

func (x *XUDP) observeHandoff(detach string, err error) {
	result := "ok"
	if errors.Is(err, io.ErrClosedPipe) {
		result = "closed_pipe"
	} else if err != nil {
		result = "other_error"
	}
	x.trace.Accepted(result)
	group := "other"
	if x.initial3478 {
		group = "3478"
	}
	age, relay := x.trace.Age(), x.trace.Result()
	handoffs.Lock()
	defer handoffs.Unlock()
	handoffs.values[Handoff{group, result, "detach", detach}]++
	handoffs.values[Handoff{group, result, "relay", relay}]++
	handoffs.values[Handoff{group, result, "activity", age}]++
}
