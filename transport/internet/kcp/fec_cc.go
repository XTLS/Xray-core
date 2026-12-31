package kcp

import (
	"encoding/binary"
	"github.com/xtls/xray-core/transport/internet/kcp/fec"
	"sync/atomic"
	"time"
)

// FECObserver is independent of the segment retransmission state machine.
type FECObserver interface {
	OnFECRecovered(groupID uint32, shardIdx uint16, kcpSN uint32, late bool)
	OnFECUnrecovered(groupID uint32, lost int)
}

var _ FECObserver = (*fecLink)(nil)

type fecCounters struct {
	recovered, late, unrecovered, overhead, wire, retransmit, warnings, backoffs, feedback, dropped atomic.Uint64
}

func (c *Connection) FECMetrics() map[string]uint64 {
	if c.fec == nil {
		return nil
	}
	s := &c.fec.stats
	return map[string]uint64{"fec_recovered_total": s.recovered.Load(), "fec_late_recovery_total": s.late.Load(), "fec_unrecovered_total": s.unrecovered.Load(), "fec_overhead_bytes": s.overhead.Load(), "fec_wire_bytes": s.wire.Load(), "fec_retransmissions_total": s.retransmit.Load(), "fec_delay_warnings_total": s.warnings.Load(), "fec_cc_backoffs_total": s.backoffs.Load(), "fec_queue_drops_total": s.dropped.Load(), "fec_peer_loss_total": s.feedback.Load()}
}
func (l *fecLink) Recovered(id uint32, index uint16, packet []byte) {
	if len(packet) < DataSegmentOverhead || binary.BigEndian.Uint16(packet) != l.conv || packet[2] != byte(CommandData) {
		return
	}
	sn := binary.BigEndian.Uint32(packet[8:])
	l.OnFECRecovered(id, index, sn, l.received.seen(sn))
}
func (l *fecLink) OnFECRecovered(id uint32, index uint16, sn uint32, late bool) {
	if late {
		l.stats.late.Add(1)
		if !l.opts.countOnly {
			return
		}
	}
	l.stats.recovered.Add(1)
}
func (l *fecLink) OnFECUnrecovered(id uint32, n int) {
	if n > 0 {
		l.stats.unrecovered.Add(uint64(n))
	}
}

// Track cumulative counters so reordering and duplication cannot double
// count a loss. Coalesce updates on reverse traffic, including normal ACKs.
func (l *fecLink) report() {
	a, b := uint32(l.stats.recovered.Load()), uint32(l.stats.unrecovered.Load())
	if !l.opts.countOnly {
		a += uint32(l.stats.late.Load())
	}
	if a == l.reported[0] && b == l.reported[1] {
		return
	}
	if time.Since(l.lastReport) < 10*time.Millisecond {
		return
	}
	if l.send(l.codec.Feedback(a, b)) == nil {
		l.reported = [2]uint32{a, b}
		l.lastReport = time.Now()
	}
}
func (l *fecLink) feedback(b []byte) {
	for i := range 2 {
		v := binary.BigEndian.Uint32(b[4*i:])
		if delta := int32(v - l.peer[i]); delta > 0 {
			l.peer[i] = v
			l.stats.feedback.Add(uint64(delta))
		}
	}
}

// The existing KCP window is measured in segments per TTI. A second,
// byte-denominated window below it covers ALL datagrams, including repairs.
// Do not take sendingWorker's mutex: its writer can already hold that lock.
// Receive-side progress never takes the sending worker lock. Ignore
// repeated and reordered cumulative ACKs, including across sequence wrap.
func (l *fecLink) noteProgress(next uint32) {
	if int32(next-l.lastAck) > 0 {
		l.lastAck = next
		l.ackEpoch.Add(1)
	}
}

// A reverse-path loss report can be delayed behind a saturated queue.
// Repeated retransmissions with no ACK progress after an established RTT
// therefore need an independent backstop. Reduce from observed wire load,
// not just a possibly much larger configured uplink. Recover on progress.
func (l *fecLink) guard(now time.Time, rtt uint32) {
	b := &l.budget
	base := b.baseline
	// A first KCP RTT sample may arrive only after local pacing has
	// built up a queue. Use actual flight time for guard cadence too.
	if b.pathMin > 0 && (base == 0 || b.pathMin < base) {
		base = b.pathMin
	}
	if base == 0 {
		base = 60
	}
	if b.sample.IsZero() {
		b.sample = now
		b.startBytes = l.stats.wire.Load()
		b.startRetry = l.stats.retransmit.Load()
		b.epoch = l.ackEpoch.Load()
		return
	}
	elapsed := now.Sub(b.sample)
	horizon := max(60*time.Millisecond, 3*time.Duration(base)*time.Millisecond)
	if elapsed < horizon {
		return
	}
	bytes, retry, epoch := l.stats.wire.Load(), l.stats.retransmit.Load(), l.ackEpoch.Load()
	stalled := epoch == b.epoch
	queued := rtt > base+max(5, base/2)
	// ACKs may be several pacing intervals apart at the floor. A silent
	// window alone is not evidence of loss, particularly on an ACK-only path.
	if !stalled {
		b.lastProgress = now
	}
	// KCP may never sample RTT for a stream of cumulative ACKs. Measure
	// the interval from a source actually reaching UDP to its ACK without
	// modifying KCP's RTT estimator. Exclude retransmitted SNs.
	if delay := l.ackDelay.Swap(0); delay > 0 {
		if b.pathMin == 0 || delay < b.pathMin {
			b.pathMin = delay
		}
		if delay > b.pathMin+max(50, b.pathMin/2) {
			b.slow = min(b.slow+1, 3)
		} else {
			b.slow = 0
		}
		b.busy = b.slow >= 2
		if b.busy {
			b.busySince = now
		}
	}
	busy := b.busy && now.Sub(b.busySince) < max(2*horizon, time.Second)
	// With an actual wire sample, prefer it over KCP SRTT (which also
	// includes sender queue time). Avoid treating a single reordered ACK
	// as evidence of a persistently growing queue.
	if b.pathMin > 0 {
		queued = false
	}
	horizon = max(horizon, 150*time.Millisecond, 4*time.Duration(b.pathMin)*time.Millisecond)
	// Do not classify startup retransmissions as congestion. The initial
	// KCP timer can expire before the first ACK on a long path.
	// A cumulative ACK after a retransmission proves delivery, not RTT.
	// Allow a full startup grace period while every sample is ambiguous.
	known := b.pathMin > 0 || b.baseline > 0
	if !known {
		horizon = max(horizon, time.Second)
	}
	established := epoch != 0 && (known || !b.lastProgress.IsZero())
	blocked := stalled && now.Sub(b.lastProgress) >= horizon
	// Give each rate change time to affect the next ACK.
	if established && retry-b.startRetry >= 2 && (blocked || busy || queued && b.guardRate == 0) && (b.guardRate == 0 || now.Sub(b.lastCut) >= horizon) {
		load := int64(float64(bytes-b.startBytes) / elapsed.Seconds())
		b.stableSince = time.Time{}
		b.lastCut = now
		previous := b.guardRate
		cap := previous
		if cap == 0 {
			cap = min(b.rate, max(load, 2*b.mtu))
		}
		b.guardRate = max(2048, cap/2)
		if b.guardRate >= b.rate {
			b.guardRate = 0
		}
		if b.guardRate > 0 && (previous == 0 || b.guardRate < previous) {
			l.stats.backoffs.Add(1)
		}
	} else if busy || b.guardRate == 0 || (stalled && retry != b.startRetry && now.Sub(b.lastProgress) > horizon*2) {
		b.stableSince = time.Time{}
	} else if !stalled {
		// KCP timestamps precede pacing and its SRTT can include our own
		// serialization delay. Probe on fresh ACKs, even with a stale SRTT.
		if b.stableSince.IsZero() {
			b.stableSince = b.sample
		}
		if now.Sub(b.stableSince) >= 250*time.Millisecond {
			b.guardRate += max(1024, b.guardRate/2)
			if b.guardRate >= b.rate {
				b.guardRate = 0
			}
			b.stableSince = now
		}
	} else if now.Sub(b.lastProgress) > max(horizon, time.Second) {
		b.stableSince = time.Time{}
	}
	b.sample = now
	b.startBytes = bytes
	b.startRetry = retry
	b.epoch = epoch
}

type wireBudget struct {
	sample, stableSince, lastProgress, busySince, lastCut time.Time
	pathMin                                               uint32
	slow                                                  int
	busy                                                  bool
	startBytes, startRetry, epoch                         uint64
	guardRate                                             int64
	rate, window, used, mtu                               int64
	owner                                                 *Connection
	ceiling                                               int64
	warn                                                  bool
	interval                                              time.Duration
	period, next, lastReduction                           time.Time
	baseline                                              uint32
	feedback                                              uint64
	ratio                                                 int64
	rtt                                                   *RoundTripInfo
}

func (l *fecLink) setBudget(c *Connection) {
	cfg := c.Config
	b := &l.budget
	b.rate = int64(cfg.UplinkCapacity) * 1024 * 1024
	b.mtu = int64(cfg.Mtu)
	b.window = int64(cfg.GetSendingInFlightSize()) * b.mtu * int64(cfg.CwndMultiplier)
	b.owner, b.ceiling = c, b.window
	b.interval = time.Duration(cfg.Tti) * time.Millisecond
	b.ratio = 100
	b.rtt = c.roundTrip
	b.warn = l.opts.delay >= 2*b.interval
	if b.warn {
		l.stats.warnings.Add(1)
	}
}

// SendingWorker calls the data writer with its lock held. Snapshot the
// same limits it uses; asynchronous repairs only read the cached byte cap
// under the link TX lock and never acquire a worker lock.
func (l *fecLink) snapshotWindow() {
	b := &l.budget
	if b.owner == nil {
		return
	}
	w := b.owner.sendingWorker
	if w == nil {
		return
	}
	segments := min(w.controlWindow, w.remoteNextNumber-w.firstUnacknowledged)
	b.window = min(b.ceiling, int64(segments)*b.mtu*int64(b.owner.Config.CwndMultiplier))
}
func (l *fecLink) pace(n int64) time.Duration {
	b := &l.budget
	if b.rtt == nil {
		return 0
	}
	now := time.Now()
	if now.Sub(b.period) >= b.interval {
		b.period = now
		b.used = 0
		rtt := b.rtt.SmoothedTime()
		l.guard(now, rtt)
		l.admission.Store(b.inputLimit())
		// HandleFastAck advances the deadline by a third of RTO. This is
		// a warning estimate, not a guarantee about the next ACK arrival.
		rto := time.Duration(b.rtt.Timeout()) * time.Millisecond
		if rto > 0 {
			warn := l.opts.delay+b.interval >= rto-rto/3
			if warn && !b.warn {
				l.stats.warnings.Add(1)
			}
			b.warn = warn
		}
		if rtt > 0 && (b.baseline == 0 || rtt < b.baseline) {
			b.baseline = rtt
		}
		losses := l.stats.feedback.Load()
		if losses != b.feedback && b.baseline > 0 && rtt > b.baseline+max(5, b.baseline/4) {
			if b.ratio > 25 && now.Sub(b.lastReduction) >= time.Duration(rtt)*time.Millisecond {
				b.ratio = max(25, b.ratio*3/4)
				b.lastReduction = now
				l.stats.backoffs.Add(1)
			}
		} else if rtt <= b.baseline+5 {
			b.ratio = min(100, b.ratio+1)
		}
		b.feedback = losses
	}
	cap := max(b.mtu, b.window*b.ratio/100)
	if b.used+n > cap {
		return max(time.Nanosecond, b.period.Add(b.interval).Sub(now))
	}
	// Two MTUs of burst allowance avoid a timer per datagram. Account for
	// elapsed time, including time spent blocked on the UDP socket.
	rate := max(int64(1), b.rate*b.ratio/100)
	burst := 2 * b.mtu
	if b.guardRate > 0 {
		rate = min(rate, b.guardRate)
		burst = min(burst, rate/100)
	}
	if b.next.Before(now) {
		b.next = now
	}
	if wait := time.Until(b.next) - time.Duration(burst*int64(time.Second)/rate); wait > 0 {
		return wait
	}
	b.next = b.next.Add(time.Duration(n * int64(time.Second) / rate))
	b.used += n
	return 0
}
func (l *fecLink) account(b []byte) {
	n := len(b)
	l.stats.wire.Add(uint64(n))
	over := fec.HeaderSize
	switch b[0] & 3 {
	case 0:
		over += fec.PrefixSize
	case 1, 3:
		over = n
	}
	l.stats.overhead.Add(uint64(over))
}

// Bound the amount of work KCP can timestamp before the pacer sees it.
// Allow a flight plus one TTI, using the same byte budget as the pacer.
// Keep the starting window within a single selective ACK.
func (b *wireBudget) inputLimit() uint32 {
	if b.guardRate > 0 {
		// A fixed four-packet limit cannot fill a recovering long path.
		// Admit up to one paced flight, bounded by the normal queue limit.
		if b.mtu <= 0 {
			return 4
		}
		return uint32(min(160, max(4, b.guardRate*int64(b.pathMin)/(1000*b.mtu))))
	}
	if b.pathMin == 0 || b.interval <= 0 || b.mtu == 0 {
		return 32
	}
	ticks := 1 + int64(time.Duration(b.pathMin)*time.Millisecond/b.interval)
	packets := min(b.window, b.rate*int64(b.interval)/int64(time.Second)) * b.ratio / 100 / b.mtu
	return uint32(min(160, max(16, packets*ticks)))
}

// Limit new application input during backoff, before KCP starts the
// retransmission clock. ACKs signal the existing output waiter as usual.
func (l *fecLink) congested() bool {
	limit := l.admission.Load()
	if limit == 0 {
		limit = 32
	}
	w := l.budget.owner.sendingWorker
	w.RLock()
	defer w.RUnlock()
	return w.window.Len() >= limit
}
