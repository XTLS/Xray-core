package tunnel

import (
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

const (
	maxStreams = 4096 // open at a time, by the peer

	// An end considers the other gone if it has not heard from it for this long.
	idleTimeout = 2 * time.Minute
	// A client with open streams sends something at least this often. With the QUIC look the interval is that
	// of a browser.
	keepalive     = 15 * time.Second
	quicKeepalive = 27 * time.Second
	// If the server falls silent for this long after sending something, the client checks whether it is still
	// there. As a mere receiver it would not notice otherwise that the path is broken.
	checkAfter = time.Second

	// defaultTallyEvery is after how many packets a tally is sent, unless the peer asks for another number.
	defaultTallyEvery = 8

	// maxKept limits the bytes of received packets and repairs that are kept for rebuilding others. The flow
	// control windows limit the data in them.
	maxKept = 2*connectionWindow + 4<<20

	datagramAge = 50 * time.Millisecond // datagrams that could not be sent for this long are dropped
	maxQueued   = 256                   // datagrams waiting to be sent
)

var (
	errGone   = errors.New("tsubasa: the peer has ended the connection")
	errIdle   = errors.New("tsubasa: the peer has been silent for too long")
	errDesync = errors.New("tsubasa: the peer has lost the state of the connection")
)

// Mux is a stream connection. It carries all streams between a client and a server.
type Mux struct {
	token     uint32
	client    bool
	accept    func(*Stream) // called for each stream that the peer opens, at a server
	reconnect func()        // called when the session has fallen silent, at a client

	wake chan struct{}
	done chan struct{}

	mu      sync.Mutex
	session *Session
	err     error
	parsed  encoding.MuxPacket
	tally   encoding.Tally
	rtt     time.Duration

	streams     map[uint64]*Stream
	peerStreams int // how many of them the peer has opened
	nextID      uint64
	finished    map[uint64]uint64 // recently finished streams, with the end of the data received
	finishedIDs []uint64

	in           inbox
	received     uint64 // bytes received on all streams
	read         uint64
	granted      uint64
	untallied    int       // packets received since the last tally
	tallyAt      time.Time // when the next tally is due
	tallyNow     bool
	tallyRepeats int // how often a tally was repeated without new packets
	tallyEvery   int
	tallyDelay   time.Duration
	paceSequence uint64 // sequence number of the peer's last PACE frame
	heardAt      time.Time
	dataAt       time.Time // when stream data last arrived, or zero once the peer has been checked since
	reconnecting bool

	outbox
}

// control is a frame about a stream other than its data.
type control struct {
	kind  byte
	id    uint64
	value uint64
	code  byte
}

func newMux(token uint32, client bool, s *Session) *Mux {
	now := time.Now()
	m := &Mux{
		token:      token,
		client:     client,
		wake:       make(chan struct{}, 1),
		done:       make(chan struct{}),
		session:    s,
		rtt:        s.state().rtt,
		streams:    make(map[uint64]*Stream),
		finished:   make(map[uint64]uint64),
		in:         newInbox(),
		granted:    connectionWindow,
		tallyEvery: defaultTallyEvery,
		tallyDelay: maxAckDelay,
		heardAt:    now,
		outbox:     outbox{credit: connectionWindow, peerWindow: streamWindow, settled: 1, next: 1, sentAt: now},
	}
	if m.nextID = 2; client {
		m.nextID = 1
	}
	s.onChange(m.signal)
	return m
}

func (m *Mux) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// openStream creates a stream to a target. The peer learns of it when the first data is written, or by
// Stream.Start.
func (m *Mux) openStream(target string) (*Stream, error) {
	if len(target) > 255 {
		return nil, errors.New("tsubasa: the target is too long: ", target)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	s := newStream(m, m.nextID, target)
	m.nextID += 2
	m.streams[s.id] = s
	return s, nil
}

// switchSession continues the connection on another session.
func (m *Mux) switchSession(s *Session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session == s || m.err != nil {
		return
	}
	m.session = s
	s.onChange(m.signal)
	m.reconnecting = false
	m.heardAt = time.Now()
	m.closeOpen()
	m.onTimeout(m.heardAt)
	m.signal()
}

func (m *Mux) current() *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}

// idle reports whether no stream is open.
func (m *Mux) idle() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams) == 0
}

func (m *Mux) fail(err error) {
	if m.err != nil {
		return
	}
	m.err = err
	for _, s := range m.streams {
		s.fail(err)
	}
	for _, d := range m.datagrams {
		d.b.Release()
	}
	m.datagrams = nil
	close(m.done)
}

// close ends the connection. The peer is told several times, because a loss would go unnoticed.
func (m *Mux) close(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return
	}
	for range 3 {
		m.session.packet(m.token, encoding.AppendStatus(nil, []byte{encoding.MuxGone}), false, time.Now()).send()
	}
	m.fail(err)
}

// receive handles a stream layer packet that arrived on a path.
func (m *Mux) receive(path uint8, b []byte, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := &m.parsed
	if err := encoding.ParseMuxPacket(b, p); m.err != nil || err != nil {
		return
	}
	defer m.signal()
	m.heardAt = now
	copied := false // the packet is a copy of one that was sent on another path
	for i := range p.Status {
		switch p.Status[i].Type {
		case encoding.MuxCopy:
			copied = true
		case encoding.MuxGone:
			m.fail(errGone)
			return
		case encoding.MuxTally:
			if m.handleTally(&p.Status[i].Tally, now); m.err != nil {
				return
			}
		}
	}
	if p.Number == 0 {
		return
	}
	m.in.dropBefore(p.Mark)
	if m.in.has(p.Number) {
		return
	}

	var member *encoding.MuxFrame
	eliciting := false
	for i := range p.Frames {
		if f := &p.Frames[i]; f.Type != encoding.MuxMember {
			eliciting = true
		} else if f.First > 0 && f.First <= p.Number && f.Index < encoding.MaxStripe {
			member = f
		}
	}
	kept := slot{}
	if member != nil {
		// A packet that cannot be kept is ignored altogether: once it is acknowledged, the peer relies on it
		// for rebuilding others.
		if kept.stripe = m.in.stripe(member.First, member.Swift); kept.stripe == nil || m.in.size > maxKept {
			return
		}
		kept.index = uint8(member.Index)
		kept.body = append(bytespool.Alloc(int32(len(p.Body)))[:0], p.Body...)
	}
	if !m.in.put(p.Number, kept) {
		return
	}
	if s := kept.stripe; s != nil {
		if s.packets++; !copied || s.packets == 1 {
			s.path = path % encoding.MaxPaths
		}
		s.last = max(s.last, p.Number)
	}
	m.tallyNow = m.in.noteArrival(p.Number, now) || m.tallyNow
	if eliciting {
		m.dataAt = now
		m.tallyRepeats = 0
		if m.untallied++; m.untallied >= m.tallyEvery {
			m.tallyNow = true
		} else if m.tallyAt.IsZero() {
			m.tallyAt = now.Add(m.tallyDelay)
		}
	}
	for i := range p.Frames {
		if m.handleFrame(&p.Frames[i], now); m.err != nil {
			return
		}
	}
	if kept.stripe != nil {
		m.rebuild(kept.stripe, now)
	}
}

// receiveDatagram handles a stream datagram that arrived outside the stream layer's packets.
func (m *Mux) receiveDatagram(id uint64, b []byte, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return
	}
	m.heardAt = now
	if s := m.stream(id); s != nil {
		s.putDatagram(b)
	}
}

// rebuild recovers the lost packets of a stripe if enough repairs have arrived.
func (m *Mux) rebuild(s *inStripe, now time.Time) {
	for _, b := range m.in.rebuild(s) {
		var p encoding.MuxPacket
		if encoding.ParseMuxPacket(b, &p) != nil || p.Number == 0 || m.in.has(p.Number) || !m.in.put(p.Number, slot{}) {
			continue
		}
		m.tallyNow = true
		for i := range p.Frames {
			if p.Frames[i].Type != encoding.MuxRepair { // a repair that had to be rebuilt itself is of no use any more
				m.handleFrame(&p.Frames[i], now)
			}
		}
	}
}

// handleFrame handles a frame of a numbered packet.
func (m *Mux) handleFrame(f *encoding.MuxFrame, now time.Time) {
	switch f.Type {
	case encoding.MuxStream:
		m.handleData(f)
	case encoding.MuxDatagram:
		if s := m.stream(f.ID); s != nil {
			s.putDatagram(f.Data)
		}
	case encoding.MuxOpen:
		if s := m.stream(f.ID); s != nil && !m.isLocal(f.ID) && s.target == "" {
			s.setTarget(string(f.Data))
			m.accept(s)
		}
	case encoding.MuxRepair:
		if s := m.in.addRepair(f); s != nil {
			m.rebuild(s, now)
		}
	case encoding.MuxCredit:
		if f.ID == 0 {
			if f.Off > m.credit {
				m.credit = f.Off
				m.queueAll()
			}
		} else if s := m.streams[f.ID]; s != nil {
			s.credit, s.creditAt, s.credited = max(s.credit, f.Off), s.sent, true
			m.queue(s)
		}
	case encoding.MuxWindows:
		// This is the initial window of all streams, including those that have not had a CREDIT yet.
		m.peerWindow = f.Span
		for _, s := range m.streams {
			if !s.credited {
				s.credit = max(f.Span, s.sent)
			}
		}
		if m.credit == connectionWindow {
			m.credit = max(f.Off, m.sentAll)
		}
		m.queueAll()
	case encoding.MuxPace:
		if f.ID > m.paceSequence {
			m.paceSequence = f.ID
			m.tallyEvery = int(min(max(f.Off, 1), defaultTallyEvery))
			m.tallyDelay = min(time.Duration(min(f.Span, 1e6))*time.Microsecond, maxAckDelay)
		}
	case encoding.MuxReset:
		if s := m.streams[f.ID]; s != nil {
			err := ErrReset
			if f.Code == encoding.ResetFailed {
				err = errors.New("tsubasa: the peer could not reach ", s.target)
			}
			s.fail(err)
			m.removeIfDone(s)
		} else if !m.isLocal(f.ID) {
			m.rememberFinished(f.ID, 0) // the OPEN frame is still on its way
		}
	}
}

func (m *Mux) isLocal(id uint64) bool { return id%2 == m.nextID%2 }

// stream returns a stream by its ID, and creates it if the peer has just opened it.
func (m *Mux) stream(id uint64) *Stream {
	if s := m.streams[id]; s != nil {
		return s
	}
	if _, over := m.finished[id]; over || id == 0 || m.isLocal(id) || m.accept == nil {
		return nil
	}
	if m.peerStreams >= maxStreams {
		m.rememberFinished(id, 0)
		m.control = append(m.control, control{kind: encoding.MuxReset, id: id, code: encoding.ResetFailed})
		m.signal()
		return nil
	}
	s := newStream(m, id, "")
	s.started, s.opened = true, true
	m.streams[id] = s
	m.peerStreams++
	return s
}

func (m *Mux) handleData(f *encoding.MuxFrame) {
	end := f.Off + uint64(len(f.Data))
	s := m.stream(f.ID)
	if s == nil {
		// The stream is finished, but its data still counts towards the connection's flow control.
		if highest, over := m.finished[f.ID]; over && end > highest {
			m.finished[f.ID] = end
			m.received += end - highest
			m.consume(int(end - highest))
		}
		return
	}
	if end > s.highest {
		m.received += end - s.highest
		s.highest = end
	}
	switch {
	case s.err != nil:
		s.discard()
	case end < f.Off || end > s.granted || m.received > m.granted:
		m.reset(s, encoding.ResetCredit)
		s.fail(errors.New("tsubasa: the peer has violated flow control"))
	case s.discarding && len(f.Data) > 0:
		s.discard()
		if f.Last {
			s.put(f.Off, f.Data, true)
			s.discard()
		} else {
			m.reset(s, encoding.ResetStopped)
			s.fail(errClosed)
		}
	default:
		s.put(f.Off, f.Data, f.Last)
	}
	m.removeIfDone(s)
}

// consume is called when stream data has been read. It extends the connection's flow control window.
func (m *Mux) consume(n int) {
	m.read += uint64(n)
	if m.read+connectionWindow >= m.granted+connectionWindow/8 {
		m.granted = m.read + connectionWindow
		m.control = append(m.control, control{kind: encoding.MuxCredit, value: m.granted})
		m.signal()
	}
}

// reset tells the peer that a stream has been aborted.
func (m *Mux) reset(s *Stream, code byte) {
	if !s.resetSent {
		s.resetSent = true
		if s.opened {
			m.control = append(m.control, control{kind: encoding.MuxReset, id: s.id, code: code})
			m.signal()
		}
	}
}

// removeIfDone removes a stream once both directions have finished.
func (m *Mux) removeIfDone(s *Stream) {
	if !s.done() || m.streams[s.id] != s {
		return
	}
	s.discard()
	delete(m.streams, s.id)
	if !m.isLocal(s.id) {
		m.peerStreams--
	}
	m.rememberFinished(s.id, s.highest)
}

func (m *Mux) rememberFinished(id, highest uint64) {
	if _, found := m.finished[id]; !found {
		m.finishedIDs = append(m.finishedIDs, id)
	}
	m.finished[id] = highest
	if len(m.finishedIDs) > 2*maxStreams {
		for _, id := range m.finishedIDs[:maxStreams] {
			delete(m.finished, id)
		}
		m.finishedIDs = append([]uint64(nil), m.finishedIDs[maxStreams:]...)
	}
}

// tallyFrame returns a tally of the received packets in at most size bytes.
func (m *Mux) tallyFrame(size int, now time.Time) []byte {
	if m.in.highest == 0 {
		return nil
	}
	m.in.settle(now)
	m.in.tally(&m.tally)
	return encoding.AppendTally(nil, &m.tally, size)
}

// tallySent is called when a tally has been sent. While packets are missing it is repeated, in case it gets
// lost.
func (m *Mux) tallySent(now time.Time) {
	m.tallyNow, m.tallyAt, m.untallied = false, time.Time{}, 0
	if m.in.next <= m.in.highest && m.tallyRepeats < 2 {
		m.tallyRepeats++
		m.tallyAt = now.Add(max(m.rtt/4, maxAckDelay))
	}
}

func (m *Mux) run() {
	timer := time.NewTimer(0)
	defer timer.Stop()
	out := make([]*datagram, 0, maxBatch)
	for {
		select {
		case <-m.done:
			return
		case <-m.wake:
		case <-timer.C:
		}
		for {
			m.mu.Lock()
			now := time.Now()
			var next time.Time
			out, next = m.nextPackets(out[:0], now)
			m.mu.Unlock()
			for i, d := range out {
				d.send()
				out[i] = nil
			}
			if len(out) < maxBatch {
				timer.Reset(max(next.Sub(now), 0))
				break
			}
		}
	}
}

func (m *Mux) queueDatagram(s *Stream, b *buf.Buffer) {
	if len(m.datagrams) >= maxQueued {
		m.datagrams[0].b.Release()
		m.datagrams = m.datagrams[1:]
	}
	m.datagrams = append(m.datagrams, queuedDatagram{s: s, b: b, at: time.Now()})
	m.signal()
}

func (m *Mux) ended() bool {
	select {
	case <-m.done:
		return true
	default:
		return false
	}
}

// silence returns how long ago the last packet arrived.
func (m *Mux) silence() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return time.Since(m.heardAt)
}

// reconnectFailed is called when no new session could be made.
func (m *Mux) reconnectFailed() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reconnecting = false
	m.signal()
}
