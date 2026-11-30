package tsudoku

import (
	"crypto/rand"
	"encoding/binary"
	"math/bits"
)

type rng uint64

func newRNG() rng {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return rng(binary.LittleEndian.Uint64(b[:]))
}

func (r rng) next() (rng, uint64) {
	r += 0xa0761d6478bd642f
	hi, lo := bits.Mul64(uint64(r), uint64(r)^0xe7037ed1a0b428db)
	return r, hi ^ lo
}

func below(x uint64, n int) int {
	return int((x >> 32) * uint64(n) >> 32)
}
