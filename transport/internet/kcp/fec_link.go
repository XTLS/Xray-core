package kcp

import (
	"encoding/binary"
	"github.com/xtls/xray-core/transport/internet/kcp/fec"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

type fecOptions struct {
	kind      fec.CodecType
	k, p      int
	delay     time.Duration
	countOnly bool
}
type sequenceTable struct {
	value [4096]uint32
	valid [4096]bool
}

func (s *sequenceTable) seen(sn uint32) bool {
	i := sn % uint32(len(s.value))
	return s.valid[i] && s.value[i] == sn
}
func (s *sequenceTable) put(sn uint32) {
	i := sn % uint32(len(s.value))
	s.value[i], s.valid[i] = sn, true
}

// One adapter per conversation. Receive and transmit locks are independent:
// no calls to KCP Input are made while either lock is held.
type fecLink struct {
	ackEpoch       atomic.Uint64
	lastAck        uint32
	tx, rx         sync.Mutex
	codec          *fec.Codec
	opts           fecOptions
	conv           uint16
	dst            io.Writer
	closer         io.Closer
	sent, received sequenceTable
	group          [][]byte
	timer          *time.Timer
	serial         uint64
	closed         bool
	stats          fecCounters
	budget         wireBudget
	reported, peer [2]uint32
	lastReport     time.Time
	// Both directions can progress independently. Protect just the
	// flight samples, never the worker locks, when observing an ACK.
	flightMu sync.Mutex
	flights  [512]struct {
		sn           uint32
		at           time.Time
		valid, acked bool
	}
	ackDelay    atomic.Uint32
	admission   atomic.Uint32
	confirmed   atomic.Uint32
	pending     [][]byte
	pacing      *time.Timer
	queued      map[uint32]bool
	control     []byte
	controlTurn bool
}

func newFECLink(o fecOptions, mtu int, conv uint16, w io.Writer, closer io.Closer) (*fecLink, error) {
	factory := fec.NewLDPC
	if o.kind == fec.TypeRaptorQ {
		factory = fec.NewRaptorQ
	} else if o.kind != fec.TypeLDPC {
		return nil, fec.ErrInvalidConfig
	}
	codec, err := factory(o.k, o.p, mtu, conv)
	if err != nil {
		return nil, err
	}
	l := &fecLink{codec: codec, opts: o, conv: conv, dst: w, closer: closer, group: make([][]byte, 0, o.k)}
	codec.SetEvents(l)
	return l, nil
}
func (l *fecLink) Close() error {
	l.tx.Lock()
	if l.closed {
		l.tx.Unlock()
		return nil
	}
	l.closed = true
	if l.pacing != nil {
		l.pacing.Stop()
	}
	l.queued = nil
	l.pending = nil
	l.control = nil
	if l.timer != nil {
		l.timer.Stop()
	}
	l.group = nil
	l.codec.Close()
	l.tx.Unlock()
	return l.closer.Close()
}

// A selective ACK can fill a hole below the highest acknowledged SN.
// Count it once, even if a retransmission made the RTT ambiguous.
func (l *fecLink) observeAck(sn uint32) {
	l.flightMu.Lock()
	defer l.flightMu.Unlock()
	p := &l.flights[sn%uint32(len(l.flights))]
	if !p.valid || p.sn != sn || p.acked {
		return
	}
	p.acked = true
	l.ackEpoch.Add(1)
	if !p.at.IsZero() {
		// One delayed cumulative ACK must not mask faster samples in the interval.
		delay := uint32(max(1, time.Since(p.at).Milliseconds()))
		for {
			v := l.ackDelay.Load()
			if v != 0 && v <= delay || l.ackDelay.CompareAndSwap(v, delay) {
				break
			}
		}
		p.at = time.Time{}
	}
}
func (l *fecLink) acknowledged(sn uint32) bool {
	if int32(l.confirmed.Load()-sn) > 0 {
		return true
	}
	l.flightMu.Lock()
	defer l.flightMu.Unlock()
	p := &l.flights[sn%uint32(len(l.flights))]
	return p.valid && p.sn == sn && p.acked
}
func frameSN(b []byte) (uint32, bool) {
	off := fec.HeaderSize
	switch b[0] & 3 {
	case 0:
		off += fec.PrefixSize
	case 2:
	default:
		return 0, false
	}
	if Command(b[off+2]) != CommandData {
		return 0, false
	}
	return binary.BigEndian.Uint32(b[off+8:]), true
}

// Workers hold their own locks through Write. Never wait for tokens on
// their stack: a blocked sender also prevents processing the next ACK.
// Frames own their storage. Alternate a coalesced ACK with queued data.
func (l *fecLink) send(b []byte) error {
	sn, data := frameSN(b)
	if data && l.queued[sn] {
		return nil
	}
	if l.pacing == nil {
		wait := l.pace(int64(len(b)))
		if wait == 0 {
			return l.emit(b)
		}
		l.pacing = time.AfterFunc(wait, l.drain)
	}
	if b[0]&3 == 2 && !data {
		l.control = b
		return nil
	}
	if len(l.pending) >= 512 {
		l.stats.dropped.Add(1)
		return nil
	}
	if data {
		if l.queued == nil {
			l.queued = make(map[uint32]bool)
		}
		l.queued[sn] = true
	}
	l.pending = append(l.pending, b)
	return nil
}
func (l *fecLink) drain() {
	l.tx.Lock()
	defer l.tx.Unlock()
	if l.closed {
		return
	}
	for len(l.pending) > 0 || l.control != nil {
		ctrl := l.control != nil && (len(l.pending) == 0 || l.controlTurn)
		b := l.control
		if !ctrl {
			b = l.pending[0]
		}
		sn, data := frameSN(b)
		stale := data && l.acknowledged(sn)
		if !stale {
			if wait := l.pace(int64(len(b))); wait > 0 {
				l.pacing.Reset(wait)
				return
			}
		}
		if ctrl {
			l.control = nil
		} else {
			if sn, ok := frameSN(b); ok {
				delete(l.queued, sn)
			}
			l.pending[0] = nil
			l.pending = l.pending[1:]
		}
		if stale {
			continue
		}
		l.controlTurn = !ctrl
		if l.emit(b) != nil {
			l.stats.dropped.Add(1)
		}
	}
	l.pacing = nil
}
func (l *fecLink) emit(b []byte) error {
	if sn, data := frameSN(b); data {
		l.flightMu.Lock()
		p := &l.flights[sn%uint32(len(l.flights))]
		if b[0]&3 == 2 {
			if p.sn == sn {
				p.at = time.Time{}
			}
		} else {
			p.sn = sn
			p.at = time.Now()
			p.valid = true
			p.acked = false
		}
		l.flightMu.Unlock()
	}
	n, err := l.dst.Write(b)
	if n == len(b) {
		l.account(b)
		if _, data := frameSN(b); data && b[0]&3 == 2 {
			l.stats.retransmit.Add(1)
		}
	}
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}
func (l *fecLink) Write(s Segment) error {
	l.tx.Lock()
	defer l.tx.Unlock()
	if l.closed {
		return io.ErrClosedPipe
	}
	if _, data := s.(*DataSegment); data {
		l.snapshotWindow()
	}
	l.report()
	raw := make([]byte, s.ByteSize())
	s.Serialize(raw)
	d, ok := s.(*DataSegment)
	// transmit is authoritative even if a very old SN has left the ring.
	if !ok || d.transmit > 1 || l.sent.seen(d.Number) {

		b, err := l.codec.Bypass(raw)
		if err != nil {
			return err
		}
		return l.send(b)
	}
	b, err := l.codec.Source(len(l.group), raw)
	if err != nil {
		return err
	}
	if err = l.send(b); err != nil {
		return err
	}
	l.sent.put(d.Number)
	l.group = append(l.group, raw)
	if len(l.group) == l.opts.k {
		l.seal()
	} else if len(l.group) == 1 {
		gen := l.serial
		l.timer = time.AfterFunc(l.opts.delay, func() {
			l.tx.Lock()
			defer l.tx.Unlock()
			if !l.closed && l.serial == gen {
				l.seal()
			}
		})
	}
	return nil
}
func (l *fecLink) seal() {
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	l.serial++
	n := len(l.group)
	frames, err := l.codec.Encode(l.group)
	clear(l.group)
	l.group = l.group[:0]
	if err != nil {
		return
	}
	// A failed repair must not ask RetryableWriter to retransmit a source.
	for _, b := range frames[n:] {
		if l.send(b) != nil {
			break
		}
	}
}
func (l *fecLink) read(b []byte) ([]Segment, error) {
	l.rx.Lock()
	defer l.rx.Unlock()
	h, body, err := fec.ParseHeader(b)
	if err != nil {
		return nil, err
	}
	packets, _, err := l.codec.Decode(b)
	if err != nil {
		return nil, err
	}
	if h.Feedback {
		l.feedback(body)
		return nil, nil
	}
	var result []Segment
	for i, pkt := range packets {
		s, rest := ReadSegment(pkt)
		if s == nil {
			continue
		}
		if len(rest) != 0 || s.Conversation() != l.conv || (!h.Bypass && s.Command() != CommandData) {
			s.Release()
			continue
		}
		if a, ok := s.(*AckSegment); ok {
			if int32(a.ReceivingNext-l.lastAck) > 0 {
				l.observeAck(a.ReceivingNext - 1)
			}
			l.noteProgress(a.ReceivingNext)
			l.confirmed.Store(l.lastAck)
			for _, sn := range a.NumberList {
				if int32(sn-l.lastAck) >= 0 {
					l.observeAck(sn)
				}
			}
		}
		if d, ok := s.(*DataSegment); ok {
			repaired := h.Repair || i != 0
			if repaired && l.received.seen(d.Number) {
				s.Release()
				continue
			}
			// A wire retransmission must still reach KCP to elicit another ACK.
			l.received.put(d.Number)
		}
		result = append(result, s)
	}
	return result, nil
}
