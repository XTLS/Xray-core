package tunnel

import (
	"math"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

const (
	initialRTT     = 200 * time.Millisecond
	initialPackets = 32 // may be in flight before the bandwidth is known
	leastPackets   = 8  // may always be in flight

	startupGain  = 2.885 // doubles the sending rate each round trip
	windowGain   = 2
	bandwidthAge = 10 // how many round trips a measured bandwidth is valid for

	// leastRound is the minimum length of what counts as a round trip. On a local network the real one is
	// shorter than the hiccups of the operating systems.
	leastRound = 5 * time.Millisecond

	minRTTAge    = 10 * time.Second
	probeRTTTime = 200 * time.Millisecond

	// Packets that are due within this time are sent together, because timers are not much more precise.
	burst = 2 * time.Millisecond

	// maxCompensation is the maximum loss that is compensated by sending more.
	maxCompensation = 0.6
)

// cycle is what the sending rate is multiplied with in turn, for one round trip each, once the bandwidth is
// known. The first phase probes for more bandwidth, and the second drains the queue that this may have built.
var cycle = [...]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

type mode uint8

const (
	modeStartup mode = iota
	modeDrain
	modeCruise
	modeProbeRTT
)

// rate is the congestion control of a path. It works like BBR, with two additions.
//
// First, loss that does not depend on the sending rate is compensated by sending more. Otherwise a path that
// loses a fifth of all packets would be sent less and less. This is the loss measured while less is sent than
// the path can take.
//
// Second, if the loss at the measured bandwidth is notably higher than below it, the bandwidth is assumed to
// be lower. Some traffic policers let a burst pass from time to time, which makes the measured bandwidth too
// high.
type rate struct {
	sent  []sentPacket // the latest packets, each at its number modulo the length
	total uint64       // bytes sent

	// By the last report:
	heard     bool   // there was one
	reported  uint64 // the number after the highest received
	packets   uint64 // number of packets received
	bytes     uint64
	bytesAt   uint64 // by the peer's clock, in microseconds
	settled   uint64 // bytes sent up to the highest packet received
	settledAt time.Time
	first     uint64 // bytes received at the first report

	// The start of the measurement for packets sent when nothing of their flight had been reported yet.
	flightNo uint32
	base     sentPacket

	srtt, rttvar time.Duration
	minRTT       time.Duration
	minRTTAt     time.Time

	mode       mode
	roundEnds  uint64 // the round ends when a packet arrives that was sent after this many bytes
	roundAt    time.Time
	bandwidths [bandwidthAge]float64 // of the last rounds that showed what the path can take
	latest     int                   // index of the latest
	newRound   bool                  // this round has not shown it yet
	full       float64               // the bandwidth when it last grew during startup
	fullRounds int
	roundRTT   time.Duration // the minimum in this round
	roundLoss  loss
	firstLoss  loss   // of the startup rounds that did not exceed the bandwidth
	limited    uint64 // until this many bytes are settled, there was less to send than the path can take

	phase   int // of cycle
	phaseAt time.Time

	lowLoss, cruiseLoss loss    // of packets sent in the second phase, and in the last six
	cruiseRate          float64 // the bandwidth measured in the last six phases
	ceiling             float64 // upper limit for the bandwidth, or zero
	ceilingCycles       int     // how many cycles are left until it is lifted
	ceilingBackoff      int     // grows each time, so that the next one lasts longer

	recent loss // of all packets

	nextSend time.Time
	limiter  *Limiter
}

type sentPacket struct {
	number    uint64
	at        time.Time
	total     uint64 // bytes sent, including this packet
	bytes     uint64 // bytes that had been received by the last report before it
	bytesAt   uint64
	settledAt time.Time // when the highest packet of that report was sent
	flight    uint32    // zero if there were earlier reports of the same flight
	limited   bool
	phase     int8
}

// loss is a moving average of packet loss.
type loss struct{ sent, came float64 }

func (l *loss) count(sent, came, span float64) {
	if l.sent+sent > span {
		l.fade(max(span-sent, 0) / max(l.sent, 1))
	}
	l.sent, l.came = l.sent+sent, l.came+came
}

func (l *loss) fade(by float64) { l.sent, l.came = l.sent*by, l.came*by }

func (l *loss) share() float64 {
	if l.sent <= 0 {
		return 0
	}
	return min(max(1-l.came/l.sent, 0), 1)
}

// deviation is the standard error of share.
func (l *loss) deviation() float64 {
	if l.sent <= 0 {
		return 1
	}
	p := max(l.share(), 1/(l.sent+1))
	return math.Sqrt(p * (1 - p) / l.sent)
}

func newRate(rtt time.Duration, limiter *Limiter, now time.Time) *rate {
	r := &rate{
		sent:    make([]sentPacket, 64),
		limiter: limiter,
		// Most paths lose something, so start with a small loss instead of waiting for the first measurement.
		recent: loss{sent: 100, came: 99},
	}
	if rtt > 0 {
		r.updateRTT(rtt, now)
	}
	return r
}

// flight returns the bytes in flight.
func (r *rate) flight() int { return int(r.total - r.settled) }

// onSend records a packet that is sent now.
func (r *rate) onSend(c encoding.Counter, size int, now time.Time) {
	number := c.Number()
	if number-r.reported >= uint64(len(r.sent)) && len(r.sent) < 1<<17 {
		grown := make([]sentPacket, 2*len(r.sent))
		for _, p := range r.sent {
			grown[p.number%uint64(len(grown))] = p
		}
		r.sent = grown
	}
	if r.flight() == 0 {
		// After a pause the elapsed time says nothing about the path.
		r.flightNo++
		r.bytesAt = 0
	}
	r.total += uint64(size)
	p := sentPacket{
		number: number, at: now, total: r.total, bytes: r.bytes, bytesAt: r.bytesAt, settledAt: r.settledAt,
		limited: r.settled < r.limited, phase: r.phaseSent(),
	}
	if r.bytesAt == 0 {
		p.flight = r.flightNo
	}
	r.sent[number%uint64(len(r.sent))] = p

	r.nextSend = later(r.nextSend, now).Add(time.Duration(float64(size) / r.pacing() * float64(time.Second)))
	if r.limiter != nil {
		r.nextSend = later(r.nextSend, r.limiter.take(size, now))
	}
}

// phaseSent returns the phase of cycle that a packet is sent in, or -1. The drain mode counts as the second
// phase.
func (r *rate) phaseSent() int8 {
	switch r.mode {
	case modeCruise:
		return int8(r.phase)
	case modeDrain:
		return 1
	}
	return -1
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// idle records that there is nothing to send, although the path could take more.
func (r *rate) idle() { r.limited = r.total + 1 }

// allows reports whether size bytes may be sent now. If not because of the pacing, at is when they may.
func (r *rate) allows(size int, now time.Time) (ok bool, at time.Time) {
	if r.flight()+size > r.window() {
		return false, time.Time{}
	}
	if at := r.nextSend.Add(-burst); at.After(now) {
		return false, at
	}
	return true, time.Time{}
}

// bandwidth returns the highest bandwidth measured lately, in bytes per second.
func (r *rate) bandwidth() float64 {
	best := 0.0
	for _, b := range r.bandwidths {
		best = max(best, b)
	}
	if r.ceiling > 0 {
		best = min(best, r.ceiling)
	}
	return best
}

// lossCompensation returns the factor by which more is sent to compensate for loss that does not depend on the
// rate.
func (r *rate) lossCompensation() float64 {
	if r.mode == modeStartup || r.lowLoss.sent < 50 {
		return 1
	}
	return 1 / (1 - min(r.lowLoss.share(), r.cruiseLoss.share(), maxCompensation))
}

func (r *rate) gain() float64 {
	switch r.mode {
	case modeStartup:
		return startupGain
	case modeDrain:
		return 1 / startupGain
	case modeCruise:
		return cycle[r.phase]
	}
	return 1
}

func (r *rate) pacing() float64 {
	least := leastPackets * typicalMTU / r.rtt().Seconds()
	if r.mode == modeStartup {
		least = 2 * float64(r.firstWindow()) / r.rtt().Seconds()
	}
	return max(r.bandwidth()*r.gain()*r.lossCompensation(), least)
}

// firstWindow returns the congestion window until the bandwidth is known. It grows with what has been
// received.
func (r *rate) firstWindow() int {
	window := initialPackets * typicalMTU
	if r.bandwidth() == 0 {
		window += int(r.bytes - r.first)
	}
	return window
}

func (r *rate) window() int {
	bandwidth := r.bandwidth() * r.lossCompensation()
	trip := r.minRTT.Seconds()
	// The peer delays its reports a little.
	held := bandwidth * (reportEvery + maxAckDelay).Seconds()
	switch r.mode {
	case modeStartup:
		return max(int(startupGain*bandwidth*trip+held), r.firstWindow())
	case modeProbeRTT:
		return max(int(bandwidth*trip/2), leastPackets*typicalMTU)
	}
	return max(int(windowGain*bandwidth*trip+held), 2*leastPackets*typicalMTU)
}

func (r *rate) rtt() time.Duration {
	if r.srtt == 0 {
		return initialRTT
	}
	return r.srtt
}

// timeout returns how long an answer may take.
func (r *rate) timeout() time.Duration {
	if r.srtt == 0 {
		return 2 * initialRTT
	}
	return r.srtt + max(4*r.rttvar, time.Millisecond) + maxAckDelay
}

func (r *rate) updateRTT(rtt time.Duration, now time.Time) {
	if r.srtt == 0 {
		r.srtt, r.rttvar = rtt, rtt/2
	} else {
		r.rttvar += ((r.srtt - rtt).Abs() - r.rttvar) / 4
		r.srtt += (rtt - r.srtt) / 8
	}
	if r.minRTT == 0 || rtt <= r.minRTT {
		r.minRTT, r.minRTTAt = rtt, now
	}
}

// onReport handles a report of the path.
func (r *rate) onReport(report *encoding.Report, now time.Time) {
	number := report.Highest.Number()
	p := &r.sent[number%uint64(len(r.sent))]
	if p.number != number || p.at.IsZero() || number+1 < r.reported || report.Packets < r.packets || report.Bytes < r.bytes {
		return // outdated
	}
	fresh := number+1 > r.reported
	if r.heard {
		r.countLoss(p, float64(number+1-r.reported), float64(report.Packets-r.packets))
	} else {
		// Reports also count the packets under the keys of the handshake, so only the differences matter.
		r.heard, r.first = true, report.Bytes
	}
	r.reported, r.packets = number+1, report.Packets
	if fresh {
		if rtt := now.Sub(p.at) - time.Duration(report.Held)*time.Microsecond; rtt > 0 {
			r.updateRTT(rtt, now)
			if r.roundRTT == 0 || rtt < r.roundRTT {
				r.roundRTT = rtt
			}
		}
		r.measureBandwidth(p, report, now)
		r.bytes, r.bytesAt = report.Bytes, report.At
		r.settled, r.settledAt = p.total, p.at
	} else {
		r.bytes = report.Bytes
	}
	r.advance(now)
}

// countLoss counts the packets whose fate a report has settled. p is the last of them.
func (r *rate) countLoss(p *sentPacket, sent, came float64) {
	r.recent.count(sent, came, 512)
	r.roundLoss.count(sent, came, math.MaxFloat64)
	switch {
	case p.phase == 1:
		r.lowLoss.count(sent, came, 2048)
	case p.phase > 1:
		r.cruiseLoss.count(sent, came, 2048)
	}
}

// measureBandwidth measures the bandwidth: the bytes received while p was in flight, divided by the time it
// took to send or to receive them, whichever is longer.
func (r *rate) measureBandwidth(p *sentPacket, report *encoding.Report, now time.Time) {
	if p.total > r.roundEnds && now.Sub(r.roundAt) >= leastRound {
		r.roundEnds, r.roundAt, r.newRound = r.total, now, true
		defer r.checkStartup(p.limited)
	}
	from, least := p, r.minRTT/2
	if p.flight != 0 {
		if r.base.flight != p.flight {
			r.base = sentPacket{flight: p.flight, bytes: report.Bytes, bytesAt: report.At, settledAt: p.at}
			return
		}
		from, least = &r.base, r.minRTT/8
	}
	if report.At <= from.bytesAt {
		return
	}
	took := max(time.Duration(report.At-from.bytesAt)*time.Microsecond, p.at.Sub(from.settledAt))
	if took < max(least, time.Millisecond) {
		return // too short for a precise measurement
	}
	bandwidth := float64(report.Bytes-from.bytes) / took.Seconds()
	if !p.limited || bandwidth > r.bandwidth() {
		if r.newRound {
			r.newRound = false
			r.latest = (r.latest + 1) % bandwidthAge
			r.bandwidths[r.latest] = 0
		}
		r.bandwidths[r.latest] = max(r.bandwidths[r.latest], bandwidth)
	}
	if p.phase > 1 && !p.limited {
		r.cruiseRate += (bandwidth - r.cruiseRate) / 8
	}
}

// checkStartup ends the startup mode once the bandwidth has not grown for three rounds. One such round is
// enough if it shows that the sending rate exceeds the bandwidth, by a queue or by more loss than before.
func (r *rate) checkStartup(limited bool) {
	lost, rtt := r.roundLoss, r.roundRTT
	r.roundLoss, r.roundRTT = loss{}, 0
	if r.mode != modeStartup || limited {
		return
	}
	over := rtt > r.minRTT*5/4+maxAckDelay
	if r.firstLoss.sent >= 20 && lost.share()-r.firstLoss.share() > max(0.05, 3*(lost.deviation()+r.firstLoss.deviation())) {
		over = true
	} else {
		r.firstLoss.count(lost.sent, lost.came, math.MaxFloat64)
	}
	if bandwidth := r.bandwidth(); bandwidth >= 1.25*r.full {
		r.full, r.fullRounds = bandwidth, 0
		return
	}
	if r.fullRounds++; r.fullRounds >= 3 || over {
		r.fullRounds = 3
		r.mode = modeDrain
	}
}

func (r *rate) advance(now time.Time) {
	trip := int(r.bandwidth() * r.minRTT.Seconds())
	switch r.mode {
	case modeDrain:
		if r.flight() <= trip {
			r.cruise(now)
		}
	case modeCruise:
		in := now.Sub(r.phaseAt)
		if in >= max(r.minRTT, leastRound) || r.phase == 1 && r.minRTT > leastRound && r.flight() <= trip {
			if r.phase++; r.phase == len(cycle) {
				r.phase = 0
				r.checkCeiling()
			}
			r.phaseAt = now
		}
	case modeProbeRTT:
		if now.Sub(r.phaseAt) >= probeRTTTime {
			r.minRTTAt = now
			if r.full == 0 || r.fullRounds < 3 {
				r.mode = modeStartup
			} else {
				r.cruise(now)
			}
		}
		return
	}
	if now.Sub(r.minRTTAt) > minRTTAge {
		if r.flight() <= trip/2 || r.flight() <= leastPackets*typicalMTU {
			// The queue is almost empty, so this is the round trip time of the path.
			r.minRTT, r.minRTTAt = r.srtt, now
			return
		}
		r.mode, r.phaseAt = modeProbeRTT, now
		r.minRTT = r.srtt
	}
}

func (r *rate) cruise(now time.Time) {
	r.mode, r.phaseAt = modeCruise, now
	r.phase = 2 + rand.IntN(len(cycle)-2) // so that different connections do not probe a shared path at the same time
}

// checkCeiling checks once per cycle whether the loss at the measured bandwidth is higher than below it.
func (r *rate) checkCeiling() {
	if r.ceilingCycles > 0 {
		if r.ceilingCycles--; r.ceilingCycles == 0 {
			r.ceiling = 0
		}
	}
	if r.lowLoss.sent < 100 || r.cruiseLoss.sent < 100 || r.cruiseRate == 0 {
		return
	}
	doubt := 2 * (r.lowLoss.deviation() + r.cruiseLoss.deviation())
	if r.cruiseLoss.share()-r.lowLoss.share() <= max(0.03, doubt) {
		r.ceilingBackoff = max(r.ceilingBackoff-1, 0)
		return
	}
	r.ceilingBackoff = min(r.ceilingBackoff+1, 5)
	r.ceiling, r.ceilingCycles = r.cruiseRate, 4<<r.ceilingBackoff
	r.bandwidths = [bandwidthAge]float64{}
	r.bandwidths[r.latest] = r.cruiseRate
	r.cruiseLoss.fade(0.1)
	r.lowLoss.fade(0.5)
}

// lossShare returns the recent packet loss.
func (r *rate) lossShare() float64 { return r.recent.share() }

// Limiter limits the sending rate of everything that shares it.
type Limiter struct {
	bytes float64 // per second

	mu   sync.Mutex
	next time.Time
}

// NewLimiter returns nil, which means no limit, if bytes is zero.
func NewLimiter(bytes uint64) *Limiter {
	if bytes == 0 {
		return nil
	}
	return &Limiter{bytes: float64(bytes)}
}

// until returns when more may be sent, or zero if it may be now.
func (l *Limiter) until(now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if at := l.next.Add(-burst); at.After(now) {
		return at
	}
	return time.Time{}
}

// take records that bytes are sent now, and returns when more may be sent.
func (l *Limiter) take(size int, now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.next = later(l.next, now).Add(time.Duration(float64(size+ipHeaders) / l.bytes * float64(time.Second)))
	return l.next
}
