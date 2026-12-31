package encoding

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"sync"
)

const (
	// HeaderSize is the size of a short packet header (section 4.2): the session ID, and the first byte and
	// the last three bytes of the counter.
	HeaderSize = 8

	// PacketOverhead is the difference in size between a packet and its frame.
	PacketOverhead = HeaderSize + tagSize

	// MaxPaths is the maximum number of paths of a session.
	MaxPaths = 16
)

// Counter identifies a packet of a session (section 4). The highest bit tells whether the packet uses the keys
// of the post-quantum exchange. The next seven bits are the path, and the rest is the packet number.
type Counter uint64

const (
	upgradedBit = 1 << 63
	pathShift   = 56
	numberMask  = 1<<pathShift - 1
)

func (c Counter) Upgraded() bool { return c&upgradedBit != 0 }
func (c Counter) Path() uint8    { return uint8(c>>pathShift) & 0x7f }
func (c Counter) Number() uint64 { return uint64(c) & numberMask }

// Session is the cryptographic state of a session: its keys, and which packet numbers have been used.
type Session struct {
	Key  *Key
	ID   uint32
	Caps Caps // in use

	initiator bool
	chain     []byte // input for upgrade

	mu       sync.Mutex
	phases   [2]*phase
	upgraded bool
}

// phase is the state for one set of keys.
type phase struct {
	seal, open cipher.AEAD
	sent       [MaxPaths]uint64
	received   [MaxPaths]replayWindow
}

func newPhase(prk []byte, context string, initiator bool) *phase {
	up := newAEAD(expand(prk, "tsubasa key c2s "+context, keySize))
	down := newAEAD(expand(prk, "tsubasa key s2c "+context, keySize))
	if initiator {
		return &phase{seal: up, open: down}
	}
	return &phase{seal: down, open: up}
}

// newSession derives a session from the shared secret of a handshake (section 3.5).
func newSession(key *Key, id uint32, initiator bool, dh, transcript []byte, peer Caps) (*Session, error) {
	if err := checkCaps(peer); err != nil {
		return nil, err
	}
	s := &Session{Key: key, ID: id, Caps: key.caps & peer, initiator: initiator}
	s.derive(dh, transcript)
	return s, nil
}

func (s *Session) derive(dh, transcript []byte) {
	prk := extract(s.Key.psk, dh)
	s.phases[0] = newPhase(prk, "v0|"+string(transcript), s.initiator)
	if s.Caps&CapKEM != 0 {
		caps := binary.LittleEndian.AppendUint64(nil, uint64(s.Caps))
		s.chain = expand(prk, "tsubasa chain v1|"+string(transcript)+string(caps), keySize)
	}
}

// upgrade switches the session to keys that also depend on the shared secret of the post-quantum exchange.
// transcript is the hash of the messages of that exchange (section 6).
func (s *Session) upgrade(shared []byte, transcript [sha256.Size]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phases[1] = newPhase(extract(s.chain, shared), "pq v1|"+string(transcript[:]), s.initiator)
	s.upgraded, s.chain = true, nil
}

// Ready reports whether the session has the keys for traffic.
func (s *Session) Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.upgraded || s.Caps&CapKEM == 0
}

// Next allocates the counter for the next packet on a path.
func (s *Session) Next(path uint8) Counter {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upgraded {
		return upgradedBit | s.next(1, path)
	}
	return s.next(0, path)
}

// NextInitial is like Next, for packets of the post-quantum exchange, which use the first keys.
func (s *Session) NextInitial() Counter {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next(0, 0)
}

func (s *Session) next(phase int, path uint8) Counter {
	n := s.phases[phase].sent[path]
	s.phases[phase].sent[path]++
	return Counter(path)<<pathShift | Counter(n)
}

func (s *Session) phase(c Counter) *phase {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.Upgraded() {
		return s.phases[1]
	}
	return s.phases[0]
}

func nonceOf(c Counter) (nonce [nonceSize]byte) {
	binary.BigEndian.PutUint64(nonce[4:], uint64(c))
	return nonce
}

// Seal encrypts a frame in place. b is the frame with HeaderSize bytes in front, and needs capacity for a tag.
func (s *Session) Seal(b []byte, c Counter) []byte {
	binary.BigEndian.PutUint32(b, s.ID)
	b[4] = byte(c >> pathShift)
	b[5], b[6], b[7] = byte(c>>16), byte(c>>8), byte(c)
	nonce := nonceOf(c)
	return s.phase(c).seal.Seal(b[:HeaderSize], nonce[:], b[HeaderSize:], b[:HeaderSize])
}

// Open decrypts a packet in place.
func (s *Session) Open(b []byte) (frame []byte, c Counter, err error) {
	if len(b) < PacketOverhead {
		return nil, 0, ErrShort
	}
	path := b[4] & 0x7f
	if binary.BigEndian.Uint32(b) != s.ID || path >= MaxPaths {
		return nil, 0, ErrMalformed
	}
	s.mu.Lock()
	p := s.phases[b[4]>>7]
	if p == nil {
		s.mu.Unlock()
		return nil, 0, ErrAuth
	}
	next := p.received[path].next
	s.mu.Unlock()

	number := nearest(next, uint64(b[5])<<16|uint64(b[6])<<8|uint64(b[7]), 24)
	c = Counter(b[4])<<pathShift | Counter(number&numberMask)
	nonce := nonceOf(c)
	frame, err = p.open.Open(b[HeaderSize:HeaderSize], nonce[:], b[HeaderSize:], b[:HeaderSize])
	if err != nil {
		return nil, 0, ErrAuth
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.received[path].take(c.Number()) {
		return nil, 0, ErrReplay
	}
	return frame, c, nil
}

// nearest returns the number nearest to by that has the given low bits.
func nearest(by, low uint64, bits int) uint64 {
	span := uint64(1) << bits
	n := by&^(span-1) | low
	switch {
	case n+span/2 < by:
		return n + span
	case n > by+span/2 && n >= span:
		return n - span
	}
	return n
}

// replayWindow accepts each packet number once. It remembers the last replayNumbers numbers, because paths can
// reorder packets by hundreds.
type replayWindow struct {
	next uint64 // the number after the highest one accepted
	seen [replayBlocks]uint64
}

const (
	replayBlocks  = 128
	replayNumbers = (replayBlocks - 1) * 64
)

func (w *replayWindow) take(n uint64) bool {
	if n+replayNumbers < w.next {
		return false
	}
	if n >= w.next {
		if w.next > 0 {
			// Clear the blocks that are skipped, which still have older numbers.
			for b := (w.next-1)/64 + 1; b <= n/64 && b <= (w.next-1)/64+replayBlocks; b++ {
				w.seen[b%replayBlocks] = 0
			}
		}
		w.next = n + 1
	}
	block, bit := &w.seen[n/64%replayBlocks], uint64(1)<<(n%64)
	if *block&bit != 0 {
		return false
	}
	*block |= bit
	return true
}
