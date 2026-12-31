// Package tunnel carries streams and datagrams between two hosts with the Tsubasa protocol. A Client opens
// streams, and a Server passes them to its Handler.
//
// A Session is the result of a handshake. It has the keys and one or more paths, each between a pair of
// addresses, and exchanges measurements of these paths with the peer. A Mux multiplexes streams over a
// session. It outlives the session: a client that loses its session makes a new one, and the Mux continues on
// that.
package tunnel

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

const (
	// DefaultMTU is the default maximum size of a UDP payload: what fits into a 1500-byte packet over IPv6.
	DefaultMTU = 1500 - 40 - 8
	// MinMTU is the UDP payload that every IPv6 path has to carry.
	MinMTU = 1280 - 40 - 8
	// MaxMTU is the UDP payload that fits into a 1500-byte packet over IPv4.
	MaxMTU = 1500 - 20 - 8

	typicalMTU = DefaultMTU
	ipHeaders  = 20 + 8

	// maxAckDelay is how long an acknowledgement may be delayed.
	maxAckDelay = 5 * time.Millisecond

	// reportEvery is how often this end asks the peer for reports of a path. A peer that has not asked gets
	// them every usualReport, and so does any peer while less than worthReport bytes have arrived since the
	// last one (section 5.3).
	reportEvery = 20 * time.Millisecond
	usualReport = 250 * time.Millisecond
	worthReport = 3200 // bytes

	// unasked is the round number of a probe that nobody asked for (section 5.4).
	unasked = 0xffffffff

	// quicWire is the size of a browser's first QUIC datagrams. leastQUIC is the size that QUIC requires every
	// path to carry.
	quicWire  = 1250
	leastQUIC = 1200
)

// Session is a session with a peer.
type Session struct {
	crypto  *encoding.Session
	look    encoding.Look
	client  bool
	mtu     int
	limiter *Limiter
	epoch   time.Time

	// write sends a datagram on a path. addr is the address of the peer, which a client ignores.
	write func(path uint8, addr net.Addr, b []byte)
	// deliver is called for each stream layer packet that arrives, and deliverDatagram for each stream
	// datagram that arrives outside of those. The data is only valid during the call.
	deliver         func(s *Session, path uint8, token uint32, packet []byte, now time.Time)
	deliverDatagram func(s *Session, d streamDatagram, now time.Time)

	ready  chan struct{} // closed once the session can carry streams
	closed chan struct{} // closed when the session has ended

	mu           sync.Mutex
	exchange     *encoding.Exchange
	retryAt      time.Time
	retryIn      time.Duration
	paths        [encoding.MaxPaths]*path
	active       *path // the path this end sends on
	heardAt      time.Time
	guardWakeAt  time.Time // when tick runs at the latest because of guard
	tokens       []token
	declarations []*declaration
	peerVersions map[byte]uint16 // of its declarations (section 5.2)
	toConfirm    []byte          // declarations of the peer that are still to be confirmed
	timer        *time.Timer

	// Stream datagrams that are sent outside the stream layer's packets, and those received.
	guard    *guard // nil unless both ends support it
	sequence uint32
	message  uint16
	pieces   encoding.Reassembler
	received []streamDatagram

	// What the peer has declared: datagrams of lostFrom to lostTo bytes do not reach it, nor any above
	// largest.
	lostFrom, lostTo, largest int

	reportInterval time.Duration // how often the peer wants a report

	ports   []byte // what a server declares to a client that asks for its ports
	changed func() // tells the Mux that the state of the path has changed
}

// path is one path of a session.
type path struct {
	id   uint8
	addr net.Addr // the peer's address, at a server
	rate *rate

	// What has been received on the path.
	heardAt       time.Time
	highest       encoding.Counter
	highestAt     time.Time
	packets       uint64
	bytes         uint64
	came          [2]uint64
	sendCame      bool   // include the bitmap of received packets in the next report
	reported      uint64 // packets at the time of the last report
	reportedBytes uint64
	reportedAt    time.Time

	// Path MTU: datagrams of up to mtu bytes are known to pass. Larger ones are probed, up to mtuGoal.
	mtu           int
	mtuGoal       int
	mtuTries      int
	mtuProbe      uint64    // packet number of the last probe
	mtuProbeAt    time.Time // zero if no probe is outstanding
	mtuProbeAfter int       // how many large packets to send before probing
}

// token identifies a stream connection that this end has sent packets of.
type token struct {
	value uint32
	known bool // the peer has used the token too, so its last byte is enough to name it
}

// streamDatagram is a received datagram of a stream.
type streamDatagram struct {
	token  uint32
	stream uint64
	b      []byte
}

// declaration is something this end declares about itself. It is sent repeatedly until the peer confirms it
// (section 5.2).
type declaration struct {
	tag     byte
	version uint16
	value   []byte
	seen    bool
	tries   int
	next    time.Time
}

type sessionConfig struct {
	look    encoding.Look
	client  bool
	mtu     int
	limiter *Limiter
	rtt     time.Duration
	addr    net.Addr
	ports   []byte
	write   func(path uint8, addr net.Addr, b []byte)

	deliver         func(s *Session, path uint8, token uint32, packet []byte, now time.Time)
	deliverDatagram func(s *Session, d streamDatagram, now time.Time)
}

func newSession(crypto *encoding.Session, config sessionConfig) (*Session, error) {
	now := time.Now()
	s := &Session{
		crypto:         crypto,
		look:           config.look,
		client:         config.client,
		mtu:            config.mtu,
		limiter:        config.limiter,
		epoch:          now,
		write:          config.write,
		ready:          make(chan struct{}),
		closed:         make(chan struct{}),
		heardAt:        now,
		peerVersions:   make(map[byte]uint16),
		ports:          config.ports,
		reportInterval: usualReport,

		deliver:         config.deliver,
		deliverDatagram: config.deliverDatagram,
	}
	s.active = s.newPath(0, config.addr, config.rtt, now)
	if crypto.Caps&encoding.CapDirect != 0 && crypto.Caps&encoding.CapGuard != 0 {
		s.guard = new(guard)
	}
	s.declare(encoding.FieldReportEvery, binary.BigEndian.AppendUint32(nil, uint32(reportEvery/time.Microsecond)))
	var frames [][]byte
	if crypto.Ready() {
		close(s.ready)
	} else {
		var err error
		if s.exchange, frames, err = encoding.NewExchange(crypto); err != nil {
			return nil, err
		}
		if s.client {
			s.retryIn = min(max(config.rtt+config.rtt/4+20*time.Millisecond, 60*time.Millisecond), time.Second)
			s.retryAt = now.Add(s.retryIn)
		}
	}
	s.timer = time.AfterFunc(s.nextTick(now), s.tick)
	s.sendInitial(s.active, frames)
	return s, nil
}

func (s *Session) newPath(id uint8, addr net.Addr, rtt time.Duration, now time.Time) *path {
	p := &path{id: id, addr: addr, rate: newRate(rtt, s.limiter, now), heardAt: now, mtu: min(MinMTU, s.mtu), mtuGoal: s.mtu}
	if s.look == encoding.LookQUIC {
		// Datagrams of this size have passed during the handshake. A browser never sends larger ones, and a
		// site does not start with larger ones either.
		p.mtu = min(quicWire, s.mtu)
		p.mtuProbeAfter = 90 + rand.IntN(90)
	}
	if s.look == encoding.LookQUIC && s.client || s.crypto.Caps&encoding.CapProbed == 0 {
		p.mtuGoal = p.mtu
	}
	s.paths[id] = p
	return p
}

// sendInitial sends frames of the post-quantum exchange.
func (s *Session) sendInitial(p *path, frames [][]byte) {
	headroom := s.look.Headroom(s.client)
	for _, frame := range frames {
		s.write(p.id, p.addr, s.crypto.Key.Hide(s.look, s.client, s.crypto.SealInitial(frame, headroom)))
	}
}

// receive handles a datagram that came from an address, already unmasked. It reports whether the datagram
// belongs to the session.
func (s *Session) receive(b []byte, from net.Addr, now time.Time) bool {
	size := len(b)
	plain, counter, err := s.crypto.Open(b)
	if err != nil {
		return err == encoding.ErrReplay
	}
	f, err := encoding.ParseFrame(plain)
	if err != nil {
		return true
	}

	s.mu.Lock()
	if s.isClosed() {
		s.mu.Unlock()
		return true
	}
	s.heardAt = now
	if s.crypto.Caps&encoding.CapKEM != 0 && counter.Upgraded() == (f.Type == encoding.FrameKEM) {
		s.mu.Unlock()
		return true // only the exchange uses the first keys, and everything else the new ones
	}
	if f.Type == encoding.FrameKEM {
		// These packets are not counted: the statistics of a path start with the packets under the new keys.
		s.handleKEM(from, &f.KEM)
		s.mu.Unlock()
		return true
	}
	p := s.countReceived(counter, size, from, now)
	if s.exchange != nil {
		s.exchange = nil // the peer has the new keys
	}
	news := s.handleFields(f.Fields, now)
	data := f.Data
	s.received = s.received[:0]
	switch f.Type {
	case encoding.FrameKeepalive:
		if len(f.Data) > 0 && f.Data[0] == 2 {
			s.shutdown()
		}
	case encoding.FrameProbeReq:
		s.answerProbes(p, &f, now)
	case encoding.FrameProbe:
		p.sendCame = true
	case encoding.FrameStreamShort:
		if f.Token = s.tokenEnding(byte(f.Token)); f.Token == 0 {
			data = nil
		}
	case encoding.FrameStream:
		s.tokenOf(f.Token).known = true
	case encoding.FrameData, encoding.FrameDataShort, encoding.FrameFrag:
		s.assemble(&f)
	case encoding.FrameSource, encoding.FrameRepair:
		if s.guard != nil {
			p.sendCame = true // the peer needs it to measure the loss
			for _, b := range s.guard.receive(&f, now) {
				if f, err := encoding.ParseFrame(b); err == nil {
					s.assemble(&f)
				}
			}
			s.wakeAt(s.guard.tickAt, now)
		}
	case encoding.FrameNack:
		if s.guard != nil {
			s.guard.answer(f.Requests, p.rate.lossShare(), now)
			if s.changed != nil {
				s.changed()
			}
		}
	}
	stream := (f.Type == encoding.FrameStream || f.Type == encoding.FrameStreamShort) && data != nil
	if f.Report || news && !stream || f.Type != encoding.FrameNone && s.reportDue(p, now) {
		s.sendFields(p, now) // a stream packet is answered with a tally soon, which can carry the fields
	}
	s.mu.Unlock()

	if stream {
		s.deliver(s, p.id, f.Token, data, now)
	}
	for _, c := range s.received {
		s.deliverDatagram(s, c, now)
	}
	return true
}

// assemble handles a DATA or FRAG frame, which carries all or a part of a stream datagram.
func (s *Session) assemble(f *encoding.Frame) {
	data := f.Data
	switch f.Type {
	case encoding.FrameData, encoding.FrameDataShort:
	case encoding.FrameFrag:
		data = s.pieces.Add(f)
	default:
		return
	}
	if token, stream, b, ok := encoding.ParseStreamDatagram(data); ok {
		s.received = append(s.received, streamDatagram{token, stream, b})
	}
}

// reportDue reports whether the peer is owed a report of a path. Its congestion control depends on them.
func (s *Session) reportDue(p *path, now time.Time) bool {
	since := now.Sub(p.reportedAt)
	return s.reportInterval > 0 && since >= s.reportInterval && (since >= usualReport || p.bytes-p.reportedBytes >= worthReport)
}

// countReceived updates the statistics of the path that a packet came on.
func (s *Session) countReceived(counter encoding.Counter, size int, from net.Addr, now time.Time) *path {
	p := s.paths[counter.Path()]
	if p == nil {
		p = s.newPath(counter.Path(), from, s.active.rate.srtt, now)
	}
	p.heardAt = now
	p.packets++
	p.bytes += uint64(size)
	switch ahead := counter.Number() - p.highest.Number(); {
	case p.packets == 1 || counter > p.highest:
		if counter.Upgraded() != p.highest.Upgraded() || p.packets == 1 {
			ahead = 128
		}
		p.came = shift(p.came, ahead)
		p.came[0] |= 1
		p.highest, p.highestAt = counter, now
		if !s.client && !sameAddr(p.addr, from) {
			// The address of the peer has changed. Another port may just be a NAT rebinding, but another host
			// is another path.
			if !sameHost(p.addr, from) {
				p.rate = newRate(p.rate.srtt, s.limiter, now)
			}
			p.addr = from
		}
	case counter.Upgraded() == p.highest.Upgraded():
		if behind := -ahead; behind < 128 {
			p.came[behind/64] |= 1 << (behind % 64)
		}
	}
	if p != s.active && now.Sub(s.active.heardAt) > max(time.Second, 4*s.active.rate.rtt()) {
		s.active = p
	}
	return p
}

// shift makes room for newer packets in the bitmap of received packets.
func shift(came [2]uint64, by uint64) [2]uint64 {
	switch {
	case by >= 128:
		return [2]uint64{}
	case by >= 64:
		return [2]uint64{0, came[0] << (by - 64)}
	}
	return [2]uint64{came[0] << by, came[1]<<by | came[0]>>(64-by)}
}

// handleKEM handles a frame of the post-quantum exchange.
func (s *Session) handleKEM(from net.Addr, f *encoding.KEMFrame) {
	if s.exchange == nil {
		return
	}
	p := s.active
	if !s.client && !s.isReady() {
		p.addr = from
	}
	frames, err := s.exchange.Receive(f)
	if err != nil {
		s.shutdown()
		return
	}
	s.sendInitial(p, frames)
	if !s.crypto.Ready() || s.isReady() {
		return
	}
	close(s.ready)
	if s.client {
		s.exchange, s.retryAt = nil, time.Time{}
		s.sendFields(p, time.Now()) // at once, because the server learns from it that the client has the keys
	}
}

func (s *Session) isReady() bool {
	select {
	case <-s.ready:
		return true
	default:
		return false
	}
}

// handleFields handles the fields of a packet. It reports whether any of them needs an answer.
func (s *Session) handleFields(fields []byte, now time.Time) (news bool) {
	for tag, value := range encoding.Fields(fields) {
		switch {
		case tag == encoding.FieldReport:
			report, ok := encoding.ParseReport(value)
			if !ok || s.paths[report.Path] == nil || !report.Highest.Upgraded() && s.crypto.Caps&encoding.CapKEM != 0 {
				continue
			}
			p := s.paths[report.Path]
			p.rate.onReport(&report, now)
			s.checkMTUProbe(p, &report, now)
			if s.changed != nil {
				s.changed()
			}
		case tag == encoding.FieldSeen:
			for ; len(value) >= 3; value = value[3:] {
				for _, d := range s.declarations {
					if d.tag == value[0] && d.version == binary.BigEndian.Uint16(value[1:]) {
						d.seen = true
					}
				}
			}
		case tag >= encoding.FieldDeclarations && len(value) >= 2:
			version := binary.BigEndian.Uint16(value)
			last, found := s.peerVersions[tag]
			if !found || int16(version-last) > 0 {
				s.peerVersions[tag] = version
				s.handleDeclaration(tag, value[2:])
			}
			s.toConfirm = append(bytes.Clone(removeSeen(s.toConfirm, tag)), tag, value[0], value[1])
			news = true
		}
	}
	return news
}

func removeSeen(seen []byte, tag byte) []byte {
	for i := 0; i < len(seen); i += 3 {
		if seen[i] == tag {
			return append(bytes.Clone(seen[:i]), seen[i+3:]...)
		}
	}
	return seen
}

// handleDeclaration handles a declaration of the peer that is new or has changed.
func (s *Session) handleDeclaration(tag byte, value []byte) {
	switch tag {
	case encoding.FieldSizes:
		if len(value) >= 6 {
			s.lostFrom, s.lostTo = int(binary.BigEndian.Uint16(value)), int(binary.BigEndian.Uint16(value[2:]))
			s.largest = int(binary.BigEndian.Uint16(value[4:]))
		}
	case encoding.FieldReportEvery:
		if len(value) >= 4 {
			s.reportInterval = time.Duration(binary.BigEndian.Uint32(value)) * time.Microsecond
		}
	case encoding.FieldCarry:
		if !s.client && len(s.ports) > 0 {
			s.declare(encoding.FieldPorts, s.ports)
		}
	}
}

func (s *Session) declare(tag byte, value []byte) {
	for _, d := range s.declarations {
		if d.tag == tag {
			if !bytes.Equal(d.value, value) {
				*d = declaration{tag: tag, version: d.version + 1, value: value}
			}
			return
		}
	}
	s.declarations = append(s.declarations, &declaration{tag: tag, version: 1, value: value})
}

// collectFields returns the fields that are due, in at most room bytes. They include reports if reports is
// set.
func (s *Session) collectFields(first *path, room int, reports bool, now time.Time) (fields []byte) {
	if len(s.toConfirm) > 0 && 2+len(s.toConfirm) <= room {
		fields = append(append(fields, encoding.FieldSeen, byte(len(s.toConfirm))), s.toConfirm...)
		s.toConfirm = nil
	}
	for _, d := range s.declarations {
		if d.seen || len(fields)+4+len(d.value) > room {
			continue
		}
		fields = encoding.AppendDeclaration(fields, d.tag, d.version, d.value)
		if !now.Before(d.next) {
			d.tries++
			d.next = now.Add(max(2*s.active.rate.rtt(), 20*time.Millisecond) << min(d.tries, 7))
			s.wake(d.next.Sub(now))
		}
	}
	if !reports {
		return fields
	}
	fields = s.appendReport(fields, first, room, now)
	for _, p := range s.paths {
		if p != nil && p != first {
			fields = s.appendReport(fields, p, room, now)
		}
	}
	return fields
}

// appendReport appends a report of a path if packets have arrived on it since the last one.
func (s *Session) appendReport(fields []byte, p *path, room int, now time.Time) []byte {
	if p.packets == p.reported || len(fields)+encoding.ReportSize > room {
		return fields
	}
	r := encoding.Report{
		Path:    p.id,
		Highest: p.highest,
		Packets: p.packets,
		Bytes:   p.bytes,
		At:      uint64(p.highestAt.Sub(s.epoch).Microseconds()),
		Held:    uint32(min(now.Sub(p.highestAt).Microseconds(), 1<<32-1)),
	}
	if p.sendCame && len(fields)+encoding.ReportSize+encoding.CameSize <= room {
		r.Came, p.sendCame = p.came, false
	}
	p.reported, p.reportedBytes, p.reportedAt = p.packets, p.bytes, now
	return encoding.AppendReport(fields, &r)
}

// sendFields sends all fields that are due in a packet of their own.
func (s *Session) sendFields(p *path, now time.Time) {
	d := s.newDatagram()
	fields := s.collectFields(p, s.limit(p)-len(d.b)-1-encoding.FieldsOverhead-encoding.TagSize, true, now)
	if len(fields) == 0 {
		datagrams.Put(d)
		return
	}
	start := len(d.b)
	d.b = append(d.b, encoding.FrameNone)
	s.finish(d, p, start, fields, 0, now)
	d.send()
}

// limit returns the maximum size of a datagram on a path.
func (s *Session) limit(p *path) int {
	limit := p.mtu
	if s.largest > 0 {
		limit = min(limit, max(s.largest, 256))
	}
	if s.lostTo > 0 && s.lostTo >= limit && s.lostFrom <= limit {
		limit = max(s.lostFrom-1, 256)
	}
	return limit
}

// capacity returns the maximum size of a stream layer packet.
func (s *Session) capacity(value uint32) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limit(s.active) - s.look.Headroom(s.client) - encoding.PacketOverhead - encoding.StreamOverhead(s.short(value))
}

// short reports whether packets of a connection can use the short frame, which names it by one byte and cannot
// be padded.
func (s *Session) short(value uint32) bool { return s.tokenOf(value).known && s.lostTo == 0 }

// datagram is an outgoing packet. It is created with the session locked, but sealed and sent without the lock.
type datagram struct {
	s       *Session
	path    uint8
	addr    net.Addr
	counter encoding.Counter
	b       []byte
	room    [MaxMTU + 28]byte
}

var datagrams = sync.Pool{New: func() any { return new(datagram) }}

// newDatagram returns a datagram that a frame can be appended to.
func (s *Session) newDatagram() *datagram {
	d := datagrams.Get().(*datagram)
	d.s = s
	d.b = d.room[:s.look.Headroom(s.client)+encoding.HeaderSize]
	return d
}

// finish completes a packet whose frame begins at start: it pads the packet to least bytes, appends the
// fields, assigns a packet number and updates the statistics of the path.
func (s *Session) finish(d *datagram, p *path, start int, fields []byte, least int, now time.Time) {
	size := len(d.b) + encoding.TagSize
	if len(fields) > 0 {
		size += len(fields) + encoding.FieldsOverhead
	}
	if size >= s.lostFrom && size <= s.lostTo && s.lostTo < s.limit(p) {
		least = max(least, s.lostTo+1)
	}
	for ; size < least; size++ {
		d.b = append(d.b, 0)
	}
	d.b = encoding.AppendFields(d.b, start, fields)
	d.path, d.addr, d.counter = p.id, p.addr, s.crypto.Next(p.id)
	p.rate.onSend(d.counter, len(d.b)+encoding.TagSize-s.look.Headroom(s.client), now)
}

// packet creates a datagram from a stream layer packet, with reports if reports is set.
func (s *Session) packet(value uint32, packet []byte, reports bool, now time.Time) *datagram {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.active
	d := s.newDatagram()
	start := len(d.b)
	d.b = append(encoding.AppendStreamHeader(d.b, value, len(packet), s.short(value)), packet...)
	room := s.limit(p) - len(d.b) - encoding.TagSize - encoding.FieldsOverhead
	s.finish(d, p, start, s.collectFields(p, room, reports, now), 0, now)
	s.maybeProbeMTU(p, len(packet))
	return d
}

// maybeProbeMTU starts probing for a larger MTU once enough large packets have been sent.
func (s *Session) maybeProbeMTU(p *path, size int) {
	if p.mtuProbeAfter > 0 && size > 1000 {
		p.mtuProbeAfter--
	}
	if p.mtuGoal > p.mtu && p.mtuProbeAt.IsZero() && p.mtuProbeAfter == 0 {
		s.wake(0) // to run probeMTU
	}
}

// datagramPackets appends to out the packets that carry a stream datagram outside the stream layer.
func (s *Session) datagramPackets(out []*datagram, token uint32, stream uint64, b []byte, now time.Time) []*datagram {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.active
	data := encoding.AppendStreamDatagram(make([]byte, 0, 16+len(b)), token, stream, b)
	send := func(frame []byte) {
		d := s.newDatagram()
		start := len(d.b)
		if s.guard != nil {
			d.b = encoding.AppendSource(d.b, s.guard.sent)
			s.guard.addSource(frame, now)
		}
		d.b = append(d.b, frame...)
		s.finish(d, p, start, s.collectFields(p, s.limit(p)-len(d.b)-encoding.TagSize-encoding.FieldsOverhead, false, now), 0, now)
		s.maybeProbeMTU(p, len(frame))
		out = append(out, d)
	}
	room := s.limit(p) - s.look.Headroom(s.client) - encoding.PacketOverhead
	if s.guard != nil {
		room -= encoding.GuardOverhead
		defer func() { s.wakeAt(s.guard.tickAt, now) }()
	}
	s.sequence++
	short := s.lostTo == 0 // the short form cannot be padded
	switch {
	case len(data) <= room-encoding.DataOverhead(short):
		send(encoding.AppendData(make([]byte, 0, room), s.sequence-1, data, short))
	case len(b) > leastQUIC && b[0]&0x40 != 0 || len(data) > 0xffff:
		// QUIC packets are dropped instead of fragmented: that is how their sender discovers the path MTU
		// (section 5.13).
	default:
		s.message++
		count := (len(data) + room - encoding.FragOverhead - 1) / (room - encoding.FragOverhead)
		for i := range count {
			from, to := len(data)*i/count, len(data)*(i+1)/count
			piece := encoding.Fragment{Message: s.message, Offset: from, Total: len(data)}
			send(encoding.AppendFrag(make([]byte, 0, room), s.sequence-1, piece, data[from:to]))
		}
	}
	return out
}

// nextRepair returns the next packet that repairs earlier datagrams, or nil if none is due.
func (s *Session) nextRepair(now time.Time) *datagram {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.guard == nil {
		return nil
	}
	d := s.newDatagram()
	start := len(d.b)
	if d.b = s.guard.repair(d.b, s.active.rate.lossShare(), now); len(d.b) == start {
		datagrams.Put(d)
		return nil
	}
	s.finish(d, s.active, start, nil, 0, now)
	return d
}

// repairAt returns when nextRepair has to be called again.
func (s *Session) repairAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.guard == nil {
		return time.Time{}
	}
	return s.guard.repairAt()
}

// sendRequests asks the peer for repairs.
func (s *Session) sendRequests(requests []encoding.Request, now time.Time) {
	for some := range slices.Chunk(requests, 64) {
		d := s.newDatagram()
		start := len(d.b)
		d.b = encoding.AppendRequests(d.b, some)
		s.finish(d, s.active, start, nil, 0, now)
		d.send()
	}
}

func (d *datagram) send() {
	s := d.s
	headroom := s.look.Headroom(s.client)
	size := len(s.crypto.Seal(d.b[headroom:], d.counter))
	s.write(d.path, d.addr, s.crypto.Key.Hide(s.look, s.client, d.b[:headroom+size]))
	d.s, d.addr = nil, nil
	datagrams.Put(d)
}

// allows reports whether congestion control permits sending a stream layer packet now. If not, at is when to
// try again, or zero if that depends on the next report of the peer.
func (s *Session) allows(size int, now time.Time) (ok bool, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active.rate.allows(size+encoding.PacketOverhead, now)
}

// limitedUntil returns when the configured rate limit permits sending again, or zero if it does now.
func (s *Session) limitedUntil(now time.Time) time.Time {
	if s.limiter == nil {
		return time.Time{}
	}
	return s.limiter.until(now)
}

// idle records that there is nothing to send at the moment.
func (s *Session) idle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active.rate.idle()
}

// pathState is a snapshot of the active path for the Mux.
type pathState struct {
	id      uint8
	rtt     time.Duration
	timeout time.Duration
	loss    float64
	window  int
	heardAt time.Time // when the last packet of the session arrived
}

func (s *Session) state() pathState {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.active.rate
	return pathState{id: s.active.id, rtt: r.rtt(), timeout: r.timeout(), loss: r.lossShare(), window: r.window(), heardAt: s.heardAt}
}

func (s *Session) tokenOf(value uint32) *token {
	for i := range s.tokens {
		if s.tokens[i].value == value {
			return &s.tokens[i]
		}
	}
	if len(s.tokens) == 16 {
		s.tokens = append(s.tokens[:0], s.tokens[1:]...)
	}
	s.tokens = append(s.tokens, token{value: value})
	return &s.tokens[len(s.tokens)-1]
}

// tokenEnding returns the latest token with the given last byte, or 0.
func (s *Session) tokenEnding(last byte) (value uint32) {
	for _, t := range s.tokens {
		if byte(t.value) == last {
			value = t.value
		}
	}
	return value
}

// answerProbes sends the probes that the peer asks for (section 5.4), within limits.
func (s *Session) answerProbes(p *path, f *encoding.Frame, now time.Time) {
	left := 256
	for _, probe := range f.Probes {
		for range min(probe.Count, 16) {
			if left--; left < 0 {
				return
			}
			s.sendProbe(p, f.Round, probe.Size, false, now)
		}
	}
}

// sendProbe sends a probe in a datagram of size bytes and returns its packet number.
func (s *Session) sendProbe(p *path, round uint32, size int, report bool, now time.Time) uint64 {
	d := s.newDatagram()
	start := len(d.b)
	d.b = encoding.AppendProbe(d.b, round, size)
	if size < len(d.b)+encoding.TagSize || size > MaxMTU {
		datagrams.Put(d)
		return 0
	}
	if report {
		encoding.RequestReport(d.b[start:])
	}
	low, high := s.lostFrom, s.lostTo
	s.lostFrom, s.lostTo = 0, 0 // a probe keeps its size, even if the peer has declared that size as lost
	s.finish(d, p, start, nil, size, now)
	s.lostFrom, s.lostTo = low, high
	number := d.counter.Number()
	d.send()
	return number
}

// probeMTU probes whether larger datagrams pass.
func (s *Session) probeMTU(p *path, now time.Time) {
	if p.mtuGoal <= p.mtu || p.mtuProbeAfter > 0 || !p.mtuProbeAt.IsZero() && now.Before(p.mtuProbeAt.Add(2*p.rate.timeout())) {
		return
	}
	if p.mtuTries++; p.mtuTries > 3 {
		p.mtuTries = 1
		if p.mtuGoal = (p.mtuGoal + p.mtu) / 2; p.mtuGoal-p.mtu < 16 {
			p.mtuGoal, p.mtuProbeAt = p.mtu, time.Time{}
			return
		}
	}
	p.mtuProbe, p.mtuProbeAt = s.sendProbe(p, unasked, p.mtuGoal, true, now), now
}

// checkMTUProbe looks in a report whether the last MTU probe has arrived.
func (s *Session) checkMTUProbe(p *path, r *encoding.Report, now time.Time) {
	if p.mtuProbeAt.IsZero() || r.Came == [2]uint64{} || r.Highest.Number() < p.mtuProbe {
		return
	}
	behind := r.Highest.Number() - p.mtuProbe
	if behind >= 128 {
		return
	}
	if r.Came[behind/64]>>(behind%64)&1 != 0 {
		p.mtu, p.mtuTries, p.mtuProbeAt = p.mtuGoal, 0, time.Time{}
	}
}

// resetMTU returns to the minimum MTU because large datagrams do not seem to arrive any more.
func (s *Session) resetMTU() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, least := s.active, min(MinMTU, s.mtu); p.mtu > least {
		p.mtuGoal, p.mtu, p.mtuTries, p.mtuProbeAt = p.mtu, least, 0, time.Time{}
	}
}

// wake makes sure that tick runs in d at the latest.
func (s *Session) wake(d time.Duration) {
	// Running too early is harmless, tick checks what is due.
	s.timer.Reset(min(d, s.nextTick(time.Now())))
}

// wakeAt makes sure that tick runs at a time at the latest, unless it is zero.
func (s *Session) wakeAt(at, now time.Time) {
	if !at.IsZero() && (s.guardWakeAt.IsZero() || at.Before(s.guardWakeAt)) {
		s.guardWakeAt = at
		s.wake(at.Sub(now))
	}
}

// nextTick returns the time until tick has something to do.
func (s *Session) nextTick(now time.Time) time.Duration {
	next := time.Hour
	if !s.retryAt.IsZero() {
		next = min(next, s.retryAt.Sub(now))
	}
	for _, d := range s.declarations {
		if !d.seen && !d.next.IsZero() {
			next = min(next, d.next.Sub(now))
		}
	}
	if p := s.active; p.mtuGoal > p.mtu && !p.mtuProbeAt.IsZero() {
		next = min(next, p.mtuProbeAt.Add(2*p.rate.timeout()).Sub(now))
	}
	if s.guard != nil && !s.guard.tickAt.IsZero() {
		next = min(next, s.guard.tickAt.Sub(now))
	}
	return max(next, 0)
}

func (s *Session) tick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isClosed() {
		return
	}
	now := time.Now()
	if !s.retryAt.IsZero() && !now.Before(s.retryAt) && s.exchange != nil {
		s.sendInitial(s.active, s.exchange.Retry())
		s.retryAt = now.Add(s.retryIn)
	}
	if s.isReady() {
		for _, d := range s.declarations {
			if !d.seen && !d.next.IsZero() && !now.Before(d.next) {
				s.sendFields(s.active, now)
				break
			}
		}
		s.probeMTU(s.active, now)
	}
	s.guardWakeAt = time.Time{}
	if s.guard != nil {
		s.sendRequests(s.guard.tick(s.active.rate.timeout(), now), now)
		s.guardWakeAt = s.guard.tickAt
	}
	s.timer.Reset(max(s.nextTick(now), time.Millisecond))
}

// onChange sets a function that is called when the state of the path has changed. It is called with the
// session locked and must not block.
func (s *Session) onChange(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.changed = f
}

func (s *Session) keepalive() time.Duration {
	if s.look == encoding.LookQUIC {
		return quicKeepalive
	}
	return keepalive
}

// silence returns how long ago the last packet arrived.
func (s *Session) silence(now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return now.Sub(s.heardAt)
}

func (s *Session) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

func (s *Session) shutdown() {
	if !s.isClosed() {
		close(s.closed)
		s.timer.Stop()
	}
}

// close ends the session and tells the peer.
func (s *Session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isClosed() {
		return
	}
	if s.crypto.Ready() {
		d := s.newDatagram()
		start := len(d.b)
		d.b = append(d.b, encoding.FrameKeepalive, 2, 0)
		s.finish(d, s.active, start, nil, len(d.b)+16+rand.IntN(64), time.Now())
		d.send()
	}
	s.shutdown()
}

func sameAddr(a, b net.Addr) bool {
	if a == b {
		return true
	}
	x, ok1 := a.(*net.UDPAddr)
	y, ok2 := b.(*net.UDPAddr)
	if ok1 && ok2 {
		return x.AddrPort() == y.AddrPort()
	}
	return a != nil && b != nil && a.String() == b.String()
}

func sameHost(a, b net.Addr) bool {
	return addrPort(a).Addr() == addrPort(b).Addr()
}

func addrPort(a net.Addr) netip.AddrPort {
	if a, ok := a.(*net.UDPAddr); ok {
		p := a.AddrPort()
		return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
	}
	p, _ := netip.ParseAddrPort(a.String())
	return p
}

var errSessionClosed = errors.New("tsubasa: the session is over")
