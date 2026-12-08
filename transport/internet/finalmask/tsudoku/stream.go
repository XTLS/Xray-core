package tsudoku

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

// stream is the deterministic byte stream every implementation must
// reproduce bit for bit to derive the same tables:
//
//	k       = HMAC-SHA256(key, label)
//	block_i = HMAC-SHA256(k, uint64be(i)),  i = 0, 1, 2, ...
type stream struct {
	mac hash.Hash
	ctr uint64
	buf [sha256.Size]byte
	off int
}

func newStream(key []byte, label string) *stream {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	return &stream{mac: hmac.New(sha256.New, m.Sum(nil)), off: sha256.Size}
}

func (s *stream) uint32() uint32 {
	if s.off == sha256.Size {
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], s.ctr)
		s.ctr++
		s.mac.Reset()
		s.mac.Write(c[:])
		s.mac.Sum(s.buf[:0])
		s.off = 0
	}
	v := binary.BigEndian.Uint32(s.buf[s.off:])
	s.off += 4
	return v
}

// Intn returns a uniform value in [0, n) by rejection sampling of
// big-endian uint32 draws: draws >= 2^32 - 2^32 mod n are discarded.
func (s *stream) intn(n int) int {
	limit := uint32(-(uint64(1<<32) % uint64(n)))
	for {
		if v := s.uint32(); limit == 0 || v < limit {
			return int(v % uint32(n))
		}
	}
}

// Perm returns a Fisher-Yates permutation of [0, n): for i from n-1 down
// to 1, swap p[i] with p[Intn(i+1)].
func (s *stream) perm(n int) []int {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j := s.intn(i + 1)
		p[i], p[j] = p[j], p[i]
	}
	return p
}
