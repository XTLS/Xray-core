package mux

import "sync/atomic"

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
