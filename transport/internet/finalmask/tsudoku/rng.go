package tsudoku

import (
	"crypto/rand"
	"encoding/binary"
	"math/bits"
)

// rng is wyrand seeded from crypto/rand. It only picks puzzles and padding,
// choices the peer never needs to reproduce, so speed matters more than
// cross-language determinism here.
type rng uint64

func newRNG() rng {
	var b [8]byte
	rand.Read(b[:])
	return rng(binary.LittleEndian.Uint64(b[:]))
}

// next returns the advanced state and a random value. Passing the state by
// value lets hot loops keep it in a register.
func (r rng) next() (rng, uint64) {
	r += 0xa0761d6478bd642f
	hi, lo := bits.Mul64(uint64(r), uint64(r)^0xe7037ed1a0b428db)
	return r, hi ^ lo
}

// below returns a value in [0, n) from the high half of x (Lemire's
// multiply-shift; the bias is below 2^-20 for every n used here).
func below(x uint64, n int) int {
	return int((x >> 32) * uint64(n) >> 32)
}
