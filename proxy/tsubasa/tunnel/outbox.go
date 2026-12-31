package tunnel

import (
	"math"
	"math/bits"
	"slices"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

const (
	maxBatch = 32 // packets created before the first of them is sent

	// A stripe has about as many packets as half the congestion window, within these bounds. With larger
	// stripes fewer repairs are wasted, but it takes longer until they can be sent.
	minStripe = 16
	maxStripe = 128

	quietTime = 2 * time.Millisecond // a stripe is closed if there is nothing more to send for this long
	swiftTime = 8 * time.Millisecond // how long a stripe of datagrams stays open
	swiftLife = time.Second          // after this its datagrams are not worth repairing

	// How likely a stripe should be complete after what is sent for it at first. In the middle of a transfer
	// another round trip for more repairs costs little, and unnecessary repairs would take the place of data.
	// At the end of a transfer it is the other way round.
	bulkConfidence = 0.8
	tailConfidence = 0.99
)

// outbox is the sending half of a Mux: packets that may still need repairs, and what is waiting to be sent.
type outbox struct {
	number  uint64       // number of the last packet
	stripes []*outStripe // stripes that the peer has not received completely, in the order of their first packets
	open    [2]*outStripe

	// The last tally of the peer: the highest packet number received, the number below which it does not wait
	// for packets any more, and the number below which it has received all.
	highest, settled, next uint64

	credit     uint64 // connection flow control: how many stream bytes the peer accepts in total
	peerWindow uint64 // initial window of each stream
	sentAll    uint64
	control    []control
	sending    []*Stream
	datagrams  []queuedDatagram
	pingDue    bool

	sentAt     time.Time // when the last numbered packet was sent
	timeouts   int       // consecutive ones without an answer
	blockedAt  time.Time // since when the congestion window has been full, or zero
	probes     int       // packets that may be sent regardless of the congestion window
	datagramAt time.Time // when a datagram was sent outside the stream layer with nothing received since, or zero
	markAt     time.Time // when to send a PING with the current mark, so that the peer can free its memory
	marked     uint64    // the last mark that was sent
	scratch    [2048]byte
}

type queuedDatagram struct {
	s  *Stream
	b  *buf.Buffer
	at time.Time
}

// outStripe is a stripe as seen by its sender.
type outStripe struct {
	first, last uint64
	swift       bool
	path        uint8
	at          time.Time // when its first packet was sent
	lastAt      time.Time // when its last packet was sent
	packets     []outPacket
	repairs     []uint64 // packet numbers of the repairs sent
	closed      bool
	halved      bool

	acked        int // leading packets that are known to have arrived
	peerPackets  int // packets that the peer has, by its last tally
	peerRepairs  int // repairs that the peer has
	resolved     int // packets and repairs whose fate was known when repairs were last scheduled
	firstPending int // index in repairs of the first whose fate is not known
	repairsDue   int // repairs still to be sent
	repairIndex  uint32
	rounds       int
}

type outPacket struct {
	number uint64
	body   []byte
	parts  []streamPart
}

// streamPart is what a packet has of a stream.
type streamPart struct {
	s    *Stream
	size int
	last bool
}

// mark returns the first packet that the peer has to keep, if the next packet has the given number.
func (m *Mux) mark(number uint64) uint64 {
	if len(m.stripes) > 0 {
		return m.stripes[0].first
	}
	return number
}

// handleTally handles a tally of the peer.
func (m *Mux) handleTally(t *encoding.Tally, now time.Time) {
	if t.Highest > m.number {
		m.fail(errDesync) // one of the ends has lost its state
		return
	}
	if t.Highest < m.highest || t.Settled < m.settled || t.Next < m.next {
		return // outdated
	}
	m.highest, m.settled, m.next = t.Highest, t.Settled, t.Next
	m.timeouts = 0
	named, end := t.Stripes, uint64(0)
	if len(named) > 0 {
		end = named[len(named)-1].First
	}
	for _, s := range m.stripes {
		for len(named) > 0 && named[0].First < s.first {
			named = named[1:]
		}
		for s.acked < len(s.packets) && s.packets[s.acked].number < t.Next {
			m.packetArrived(&s.packets[s.acked])
			s.acked++
		}
		switch {
		case s.closed && s.last < t.Next:
			m.dropStripe(s)
			continue
		case len(named) > 0 && named[0].First == s.first:
			if s.closed && (named[0].Whole || named[0].Packets >= len(s.packets)) {
				m.dropStripe(s)
				continue
			}
			s.peerPackets, s.peerRepairs = named[0].Packets, named[0].Repairs
		case s.first < t.Settled && (!t.More || s.first < end):
			s.peerPackets, s.peerRepairs = s.acked, 0 // the tally would list the stripe if the peer had more of it
		}
		m.checkLoss(s, now)
	}
	m.pruneStripes(now)
}

func (m *Mux) packetArrived(p *outPacket) {
	for _, part := range p.parts {
		part.s.unacked -= part.size
		part.s.finAcked = part.s.finAcked || part.last
		m.removeIfDone(part.s)
	}
	p.parts = nil
}

// dropStripe forgets a stripe because the peer has all of it, or because it is not needed any more.
func (m *Mux) dropStripe(s *outStripe) {
	for i := range s.packets {
		m.packetArrived(&s.packets[i])
		bytespool.Free(s.packets[i].body)
	}
	s.packets, s.repairs, s.repairsDue = nil, nil, 0
	for i, open := range m.open {
		if open == s {
			m.open[i] = nil
		}
	}
}

func (s *outStripe) dropped() bool { return len(s.packets) == 0 }

func (m *Mux) pruneStripes(now time.Time) {
	if len(m.stripes) == 0 {
		return
	}
	if m.stripes = slices.DeleteFunc(m.stripes, (*outStripe).dropped); len(m.stripes) == 0 {
		m.markAt = now.Add(time.Second)
	}
}

// inFlight returns how many packets and repairs of a stripe may still arrive.
func (m *Mux) inFlight(s *outStripe) (packets, repairs int) {
	for i := len(s.packets) - 1; i >= 0 && s.packets[i].number >= m.settled; i-- {
		packets++
	}
	for s.firstPending < len(s.repairs) && s.repairs[s.firstPending] < m.settled {
		s.firstPending++
	}
	return packets, len(s.repairs) - s.firstPending
}

// checkLoss schedules more repairs if the peer has lost packets of a stripe.
func (m *Mux) checkLoss(s *outStripe, now time.Time) {
	if s.swift && now.Sub(s.at) > swiftLife {
		m.dropStripe(s)
		return
	}
	packets, repairs := m.inFlight(s)
	resolved := len(s.packets) - packets + len(s.repairs) - repairs
	if resolved == s.resolved || s.peerPackets+s.peerRepairs >= resolved && (packets+repairs > 0 || !s.closed) {
		return // no further losses are known
	}
	s.resolved = resolved
	m.closeStripe(s)
	m.scheduleRepairs(s)
	if s.repairsDue == 0 && packets+repairs == 0 {
		s.repairsDue = 1 // The peer should have enough, but now and then a repair depends on the others and does not help.
	}
}

// scheduleRepairs schedules as many repairs as are likely to complete the stripe, given what is in flight.
func (m *Mux) scheduleRepairs(s *outStripe) {
	confidence := bulkConfidence
	if len(m.sending) == 0 || s.swift || s.rounds > 1 {
		confidence = tailConfidence
	}
	s.rounds++
	packets, repairs := m.inFlight(s)
	needed := len(s.packets) - s.peerPackets
	if s.halved {
		needed, packets = 2*needed, 2*packets
	}
	s.repairsDue = max(sendCount(needed-s.peerRepairs, m.session.state().loss, confidence)-packets-repairs, 0)
}

// sendCount returns how many packets have to be sent for needed of them to arrive with the given confidence,
// if each is lost with probability loss.
func sendCount(needed int, loss, confidence float64) int {
	if needed <= 0 || loss <= 0 {
		return max(needed, 0)
	}
	loss = min(loss, 0.8)
	// chance is the probability that the last one needed is the n-th packet: a negative binomial distribution.
	n, chance := needed, math.Pow(1-loss, float64(needed))
	for sum := chance; sum < confidence && n < 6*needed+8; sum += chance {
		chance *= loss * float64(n) / float64(n-needed+1)
		n++
	}
	return n
}

// closeStripe prevents that more packets are added to a stripe.
func (m *Mux) closeStripe(s *outStripe) {
	s.closed = true
	for i, open := range m.open {
		if open == s {
			m.open[i] = nil
		}
	}
}

// closeOpen closes the open stripes.
func (m *Mux) closeOpen() {
	for _, s := range m.open {
		if s != nil {
			m.closeStripe(s)
			m.scheduleRepairs(s)
		}
	}
}

// nextPackets creates the packets that can be sent now, and returns when it has to be called again.
func (m *Mux) nextPackets(out []*datagram, now time.Time) ([]*datagram, time.Time) {
	if m.err != nil {
		return out, now.Add(time.Hour)
	}
	if m.session.isClosed() && !m.client {
		// The client is expected to return with another session.
		if now.Sub(m.heardAt) > idleTimeout {
			m.fail(errIdle)
		}
		return out, m.heardAt.Add(idleTimeout + time.Second)
	}
	state := m.session.state()
	m.rtt = state.rtt
	next := m.runTimers(state, now)
	size := m.session.capacity(m.token)
	out, at := m.sendDatagrams(out, size, state, now)
	next = earlier(next, at)
	for len(out) < maxBatch {
		if m.probes == 0 {
			if ok, at := m.session.allows(size, now); !ok {
				if m.hasWork() {
					next = earlier(next, at)
					if at.IsZero() && m.blockedAt.IsZero() {
						m.blockedAt = now
					}
				}
				break
			}
			m.blockedAt = time.Time{}
		}
		packet, tells := m.nextPacket(size, state, now)
		if packet == nil {
			m.session.idle()
			break
		}
		m.probes = max(m.probes-1, 0)
		out = append(out, m.session.packet(m.token, packet, tells, now))
	}
	if m.tallyNow && len(out) < maxBatch {
		// Tallies are sent even if the congestion window is full, because they are what opens the window of
		// the peer.
		if status := m.tallyFrame(size/2, now); status != nil {
			out = append(out, m.session.packet(m.token, encoding.AppendStatus(m.scratch[:0], status), true, now))
		}
		m.tallySent(now)
	}
	for _, s := range m.open {
		if s != nil {
			next = earlier(next, m.closesAt(s))
		}
	}
	for _, at := range [...]time.Time{m.tallyAt, m.answerBy(state), m.reportBy(state), m.session.repairAt()} {
		next = earlier(next, at)
	}
	return out, next
}

func (m *Mux) peerHas(c encoding.Caps) bool { return m.session.crypto.Caps&c == c }

// sendDatagrams sends the waiting datagrams, and repairs of earlier ones. If the rate limit stops it, it
// returns when to continue.
//
// Datagrams are not subject to congestion control. The applications that send them have their own, and
// delaying datagrams would interfere with it.
func (m *Mux) sendDatagrams(out []*datagram, size int, state pathState, now time.Time) ([]*datagram, time.Time) {
	for len(out) < maxBatch {
		if at := m.session.limitedUntil(now); !at.IsZero() {
			return out, at
		}
		if d := m.session.nextRepair(now); d != nil {
			out = append(out, d)
			continue
		}
		d := m.freshDatagram(now)
		if d == nil {
			break
		}
		fits := d.size() <= m.datagramRoom(size)
		if fits && !m.peerHas(encoding.CapDirect|encoding.CapGuard) {
			// Without CapGuard only datagrams inside stream layer packets are repaired.
			packet, tells := m.nextPacket(size, state, now)
			out = append(out, m.session.packet(m.token, packet, tells, now))
			continue
		}
		if m.peerHas(encoding.CapDirect) {
			out = m.session.datagramPackets(out, m.token, d.s.id, d.b.Bytes(), now)
			if m.datagramAt.Before(state.heardAt) {
				m.datagramAt = now
			}
		}
		m.dropDatagram()
	}
	return out, time.Time{}
}

// datagramRoom returns the maximum size of DATAGRAM frames in the next packet.
func (m *Mux) datagramRoom(size int) int {
	number := m.number + 1
	return size - uvarintLen(number) - uvarintLen(number-m.mark(number)) - m.memberSize(true, number)
}

func earlier(a, b time.Time) time.Time {
	if b.IsZero() || !a.IsZero() && a.Before(b) {
		return a
	}
	return b
}

// closesAt returns when an open stripe has to be closed even though it is not full.
func (m *Mux) closesAt(s *outStripe) time.Time {
	if s.swift {
		return s.at.Add(swiftTime)
	}
	if len(m.sending) > 0 {
		return time.Time{}
	}
	return s.lastAt.Add(quietTime)
}

// runTimers handles expired timers, and returns when the next one expires.
func (m *Mux) runTimers(state pathState, now time.Time) (next time.Time) {
	if now.Sub(m.heardAt) > idleTimeout {
		m.fail(errIdle)
		return now.Add(time.Hour)
	}
	next = m.heardAt.Add(idleTimeout + time.Millisecond)

	if !m.tallyAt.IsZero() && !now.Before(m.tallyAt) || m.in.settle(now) {
		m.tallyNow = true
	}
	next = earlier(next, m.in.settleAt())

	for _, s := range m.open {
		if s == nil {
			continue
		}
		if at := m.closesAt(s); s.path != state.id || !at.IsZero() && !now.Before(at) {
			m.closeStripe(s)
			m.scheduleRepairs(s)
		}
	}

	if at := m.answerBy(state); !at.IsZero() && !now.Before(at) {
		m.onTimeout(now)
	}
	if at := m.reportBy(state); !at.IsZero() && !now.Before(at) {
		m.datagramAt = time.Time{}
		m.pingDue = true
	}
	if m.client && m.timeouts > 2 && !m.reconnecting && m.reconnect != nil && now.Sub(m.heardAt) > max(1500*time.Millisecond, 6*state.timeout) {
		m.reconnecting = true
		go m.reconnect()
	}

	if m.client && len(m.streams) > 0 {
		at := later(m.sentAt, m.heardAt).Add(m.session.keepalive())
		if !m.dataAt.IsZero() {
			at = earlier(at, later(m.sentAt, m.dataAt).Add(checkAfter))
		}
		if !now.Before(at) {
			m.pingDue = true
			m.dataAt = time.Time{}
		} else {
			next = earlier(next, at)
		}
	}
	if !m.markAt.IsZero() {
		if !now.Before(m.markAt) {
			m.markAt = time.Time{}
			m.pingDue = m.pingDue || m.number > m.marked
		} else {
			next = earlier(next, m.markAt)
		}
	}
	return next
}

// answerBy returns when a tally of the peer is overdue, or zero if none is expected. One is also expected
// while the congestion window is full, even if it was filled by tallies, which have no numbers.
func (m *Mux) answerBy(state pathState) time.Time {
	if m.number < m.settled && len(m.stripes) == 0 && m.blockedAt.IsZero() {
		return time.Time{}
	}
	return later(m.sentAt, m.blockedAt).Add(state.timeout << min(m.timeouts, 6))
}

// reportBy returns when it is overdue that the peer reports datagrams sent outside the stream layer, or zero.
// Tallies do not cover these.
func (m *Mux) reportBy(state pathState) time.Time {
	if !m.datagramAt.After(state.heardAt) {
		return time.Time{}
	}
	return m.datagramAt.Add(usualReport + state.timeout)
}

// onTimeout is called when a tally is overdue. It sends something that the peer has to answer.
func (m *Mux) onTimeout(now time.Time) {
	m.timeouts++
	m.sentAt, m.blockedAt = now, time.Time{}
	m.probes = 2
	if m.timeouts == 3 {
		m.session.resetMTU() // maybe large datagrams do not pass any more
	}
	for _, s := range m.stripes {
		if !s.dropped() {
			m.closeStripe(s)
			s.repairsDue = max(s.repairsDue, 2)
			return
		}
	}
	m.pingDue = true
}

// hasWork reports whether there is anything to send besides tallies.
func (m *Mux) hasWork() bool {
	return len(m.sending) > 0 || len(m.datagrams) > 0 || len(m.control) > 0 || m.pingDue || m.stripeToRepair() != nil
}

func (m *Mux) stripeToRepair() *outStripe {
	var first *outStripe
	for _, s := range m.stripes {
		if s.repairsDue > 0 && (first == nil || s.swift && !first.swift) {
			first = s
		}
	}
	return first
}

// nextPacket creates the next packet of at most size bytes, or returns nil if there is nothing to send. tells
// reports whether the packet includes a tally.
//
// Datagrams go first. Repairs are next, because the receiver may be waiting for what they rebuild, and then
// stream data.
func (m *Mux) nextPacket(size int, state pathState, now time.Time) (packet []byte, tells bool) {
	number := m.number + 1
	mark := m.mark(number)
	header := uvarintLen(number) + uvarintLen(number-mark)

	var least int // the space that is needed in any case
	var repaired *outStripe
	datagram := m.freshDatagram(now)
	if datagram != nil && datagram.size() > m.datagramRoom(size) {
		datagram = nil
	}
	switch {
	case datagram != nil:
		least = datagram.size() + m.memberSize(true, number)
	case m.stripeToRepair() != nil:
		repaired = m.stripeToRepair()
		m.splitIfTooLong(repaired, size-header)
		least = encoding.MuxRepairOverhead + repaired.longest()
	case len(m.control) > 0 || m.pingDue || m.probes > 0 || m.nextStream(now) != nil:
		least = size * 3 / 4
	default:
		return nil, false
	}

	// A pending tally is included if there is room for it and for a report of the path.
	var status []byte
	if m.tallyNow || !m.tallyAt.IsZero() {
		if room := size - header - least - encoding.ReportSize - encoding.FieldsOverhead - 3; room >= 24 {
			status = m.tallyFrame(room, now)
		}
	}
	if tells = status != nil; tells {
		size -= encoding.ReportSize + encoding.FieldsOverhead
	}
	b := encoding.AppendStatus(m.scratch[:0], status)
	start := len(b)
	b = encoding.AppendMuxHeader(b, number, mark)

	switch {
	case datagram != nil:
		b = m.appendDatagrams(b, size-m.memberSize(true, number))
		b = m.addToStripe(b, start, number, nil, true, state, now)
	case repaired != nil:
		b = m.appendRepair(b, repaired, number)
	default:
		// A repair of this packet has to fit into a packet too, and can have a longer header.
		limit := min(size, start+size-encoding.MuxRepairOverhead-4) - encoding.MaxMemberSize
		empty := len(b)
		var parts []streamPart
		if b, parts = m.appendFrames(b, limit, now); len(b) > empty {
			b = m.addToStripe(b, start, number, parts, false, state, now)
		} else if m.pingDue || m.probes > 0 {
			b = append(b, encoding.MuxPing)
		} else {
			return nil, false
		}
	}
	if tells {
		m.tallySent(now)
	}
	m.number, m.marked, m.sentAt, m.pingDue = number, mark, now, false
	return b, tells
}

// memberSize returns the size of the frame that assigns the next packet to a stripe.
func (m *Mux) memberSize(swift bool, number uint64) int {
	kind := 0
	if swift {
		kind = 1
	}
	if s := m.open[kind]; s != nil && number-s.first < encoding.MaxSpan {
		return 1 + uvarintLen(uint64(len(s.packets))) + uvarintLen(number-s.first)
	}
	return 1 + 1 + 1
}

// addToStripe adds a packet, which is the end of b from start on, to the open stripe.
func (m *Mux) addToStripe(b []byte, start int, number uint64, parts []streamPart, swift bool, state pathState, now time.Time) []byte {
	kind := 0
	if swift {
		kind = 1
	}
	s := m.open[kind]
	if s != nil && number-s.first >= encoding.MaxSpan {
		// Repairs of other stripes were sent in between, and have used up the numbers.
		m.closeStripe(s)
		m.scheduleRepairs(s)
		s = nil
	}
	if s == nil {
		s = &outStripe{first: number, swift: swift, path: state.id, at: now}
		m.open[kind] = s
		m.stripes = append(m.stripes, s)
	}
	b = encoding.AppendMember(b, len(s.packets), number-s.first, swift)
	body := append(bytespool.Alloc(int32(len(b) - start))[:0], b[start:]...)
	s.packets = append(s.packets, outPacket{number: number, body: body, parts: parts})
	s.last, s.lastAt = number, now
	if len(s.packets) >= min(max(state.window/typicalMTU/2, minStripe), maxStripe) {
		m.closeStripe(s)
		m.scheduleRepairs(s)
	}
	return b
}

func (s *outStripe) bodies() [][]byte {
	bodies := make([][]byte, len(s.packets))
	for i := range s.packets {
		bodies[i] = s.packets[i].body
	}
	return bodies
}

// longest returns the size of the longest source of the stripe's repairs.
func (s *outStripe) longest() (n int) {
	for i := range s.packets {
		n = max(n, len(s.packets[i].body))
	}
	if s.halved {
		n = (n + 1) / 2
	}
	return n
}

// splitIfTooLong switches to repairs of half packets if repairs of whole packets do not fit the path MTU,
// which may have shrunk.
func (m *Mux) splitIfTooLong(s *outStripe, room int) {
	if !s.halved && encoding.MuxRepairOverhead+s.longest() > room {
		s.halved, s.peerRepairs = true, 0
		s.repairs, s.firstPending = nil, 0
		s.repairsDue = max(2*s.repairsDue, 2)
	}
}

func (m *Mux) appendRepair(b []byte, s *outStripe, number uint64) []byte {
	repair := encoding.StripeRepair{
		First: s.first, Span: s.last - s.first, Count: len(s.packets), Index: s.repairIndex, Swift: s.swift, Whole: !s.halved, Sources: s.bodies(),
	}
	if s.halved {
		repair.Sources = encoding.Halves(repair.Sources)
	}
	s.repairIndex++
	s.repairsDue--
	s.repairs = append(s.repairs, number)
	return repair.Append(b, number)
}

// size returns the size of the DATAGRAM frame.
func (d *queuedDatagram) size() int {
	n := int(d.b.Len())
	return 1 + uvarintLen(d.s.id) + uvarintLen(uint64(n)) + n
}

// freshDatagram returns the first waiting datagram, after dropping those that have waited too long.
func (m *Mux) freshDatagram(now time.Time) *queuedDatagram {
	for len(m.datagrams) > 0 {
		d := &m.datagrams[0]
		if d.s.err == nil && now.Sub(d.at) <= datagramAge {
			if !d.s.opened {
				return nil // the OPEN frame of its stream has to be sent first
			}
			return d
		}
		m.dropDatagram()
	}
	m.datagrams = nil
	return nil
}

func (m *Mux) dropDatagram() {
	m.datagrams[0].b.Release()
	m.datagrams[0] = queuedDatagram{}
	m.datagrams = m.datagrams[1:]
}

func (m *Mux) appendDatagrams(b []byte, limit int) []byte {
	for len(m.datagrams) > 0 {
		d := &m.datagrams[0]
		if !d.s.opened || len(b)+d.size() > limit {
			break
		}
		b = encoding.AppendDatagram(b, d.s.id, d.b.Bytes())
		m.dropDatagram()
	}
	return b
}

// queue adds a stream to those waiting to send, if it has something to send.
func (m *Mux) queue(s *Stream) {
	if s.queued || m.err != nil || !s.sendable() {
		return
	}
	if now := time.Now(); now.Sub(s.restAt) > m.rtt {
		s.burst = 0
	}
	s.queued = true
	m.sending = append(m.sending, s)
	m.signal()
}

func (m *Mux) queueAll() {
	for _, s := range m.streams {
		m.queue(s)
	}
}

// nextStream selects the stream to send for. Streams that have sent little lately take precedence, others take
// turns.
func (m *Mux) nextStream(now time.Time) *Stream {
	best := -1
	for i := 0; i < len(m.sending); {
		s := m.sending[i]
		if !s.sendable() {
			s.queued = false
			s.restAt = now
			m.sending = slices.Delete(m.sending, i, i+1)
			continue
		}
		if s.burst < urgent {
			return s
		}
		if best < 0 {
			best = i
		}
		i++
	}
	if best < 0 {
		return nil
	}
	return m.sending[best]
}

// appendFrames appends control frames and stream data up to limit.
func (m *Mux) appendFrames(b []byte, limit int, now time.Time) ([]byte, []streamPart) {
	for len(m.control) > 0 && len(b)+1+9+9 <= limit {
		c := m.control[0]
		m.control = m.control[1:]
		if c.kind == encoding.MuxCredit {
			b = encoding.AppendCredit(b, c.id, c.value)
		} else {
			b = encoding.AppendReset(b, c.id, c.code)
		}
	}
	var parts []streamPart
	for {
		s := m.nextStream(now)
		if s == nil {
			return b, parts
		}
		if !s.opened {
			target := s.target
			if s.flow {
				target = datagramPrefix + target
			}
			if len(b)+encoding.MaxOpenOverhead+len(target) > limit {
				return b, parts
			}
			b = encoding.AppendOpen(b, s.id, target)
			s.opened = true
			b = m.appendDatagrams(b, limit) // the first datagram arrives with it
			continue
		}
		n := min(limit-len(b)-encoding.MaxStreamOverhead, s.size, int(min(s.sendWindow(), 1<<30)))
		if n < 0 || n < min(s.size, 32) && len(parts) > 0 || n == 0 && s.size > 0 {
			return b, parts
		}
		last := s.closing && n == s.size
		b = encoding.AppendStream(b, s.id, s.sent, n, last)
		at := len(b)
		b = b[:at+n]
		s.pending, _ = buf.SplitBytes(s.pending, b[at:])
		full := s.size >= maxPending
		s.size -= n
		s.sent += uint64(n)
		s.burst += n
		s.unacked += n
		m.sentAll += uint64(n)
		s.finSent = last
		if full && s.size < maxPending {
			s.writable.Broadcast()
		}
		parts = append(parts, streamPart{s: s, size: n, last: last})
		if s.burst >= urgent && len(m.sending) > 1 {
			if i := slices.Index(m.sending, s); i >= 0 {
				m.sending = append(slices.Delete(m.sending, i, i+1), s)
			}
		}
	}
}

// uvarintLen returns the encoded size of a varint.
func uvarintLen(v uint64) int { return (bits.Len64(v|1) + 6) / 7 }
