package tsudoku

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

type Stream struct {
	mac hash.Hash
	ctr uint64
	buf [sha256.Size]byte
	off int
}

func NewStream(key []byte, label string) *Stream {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	return &Stream{mac: hmac.New(sha256.New, m.Sum(nil)), off: sha256.Size}
}

func (s *Stream) uint32() uint32 {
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

func (s *Stream) Intn(n int) int {
	if n <= 0 {
		return 0
	}
	limit := uint32(-(uint64(1<<32) % uint64(n)))
	for {
		v := s.uint32()
		if limit == 0 || v < limit {
			return int(v % uint32(n))
		}
	}
}

func (s *Stream) Perm(n int) []int {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j := s.Intn(i + 1)
		p[i], p[j] = p[j], p[i]
	}
	return p
}
