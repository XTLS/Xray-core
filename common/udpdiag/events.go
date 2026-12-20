package udpdiag

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/signal"
)

// Event timestamps describe relay reads, not delivery to the application.
type Event struct {
	Kind, Result         string
	At, LastUp, LastDown int64
	Attempt              uint64
	TCP                  *TCPInfo
}
type observer struct {
	emit     func(Event)
	up, down atomic.Int64
	next     atomic.Uint64
	pending  atomic.Uint64
}

func (t *Trace) Observe(fn func(Event)) {
	if t != nil && fn != nil {
		t.obs.CompareAndSwap(nil, &observer{emit: fn})
	}
}

// Callbacks run inside dispatch and must never block or reenter mux.
func (t *Trace) Note(kind, result string) {
	if t != nil {
		if o := t.obs.Load(); o != nil {
			o.send(kind, result, o.next.Load())
		}
	}
}

func (o *observer) send(kind, result string, n uint64) {
	o.emit(Event{kind, result, time.Now().UnixMilli(), o.up.Load(), o.down.Load(), n, nil})
}

func (t *Trace) Attempt(detach string) {
	if t == nil {
		return
	}
	if o := t.obs.Load(); o != nil {
		n := o.next.Add(1)
		o.send("attempt", detach, n)
		o.pending.Store(n)
	}
}

func (t *Trace) Accepted(result string) {
	if t == nil {
		return
	}
	if o := t.obs.Load(); o != nil {
		if result != "ok" {
			o.pending.Store(0)
		}
		o.send("handoff", result, o.next.Load())
	}
}

type direction struct {
	signal.ActivityUpdater
	o    *observer
	down bool
}

func (a direction) Update() {
	a.ActivityUpdater.Update()
	now := time.Now().UnixMilli()
	if !a.down {
		a.o.up.Store(now)
		return
	}
	first := a.o.down.Swap(now) == 0
	if first {
		a.o.send("initial_down", "read", 0)
	}
	if n := a.o.pending.Load(); n != 0 && a.o.pending.CompareAndSwap(n, 0) {
		a.o.send("first_down", "read", n)
	}
}

func (t *Trace) Direction(a signal.ActivityUpdater, down bool) signal.ActivityUpdater {
	if t != nil {
		if o := t.obs.Load(); o != nil {
			return direction{a, o, down}
		}
	}
	return a
}

type attachKey struct{}

func WithAttach(ctx context.Context, fn func(*Trace)) context.Context {
	return context.WithValue(ctx, attachKey{}, fn)
}

func (t *Trace) Attach(ctx context.Context) {
	if fn, _ := ctx.Value(attachKey{}).(func(*Trace)); fn != nil && t != nil && t.obs.Load() != nil {
		fn(t)
	}
}

// TCPInfo describes the inbound TCP socket only. Delays are kernel ages.
type TCPInfo struct {
	RTT, RTTVar, TotalRetrans, Lost, Unacked, LastRecvMS, LastSendMS uint32
	StartRTT, StartRetrans                                           uint32
	HasStart                                                         bool
}

func (t *Trace) ParentEnd(result string, info *TCPInfo) {
	if t != nil {
		if o := t.obs.Load(); o != nil {
			o.emit(Event{"parent_end", result, time.Now().UnixMilli(), o.up.Load(), o.down.Load(), o.next.Load(), info})
		}
	}
}
