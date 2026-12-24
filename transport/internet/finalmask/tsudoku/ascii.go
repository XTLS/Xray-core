package tsudoku

import (
	"errors"
	"math/bits"
)

// ASCII codec (the first handshakeBytes of each direction). A plaintext
// byte b maps to grid allGrids[perm[b]], where perm is a keyed permutation
// of the 288 grids, and is sent as four hints that single out that grid
// among all 288, in random order. Padding bytes may precede any hint.
//
// In the dense layout a hint for value v at cell p is the byte 0x40|v<<4|p,
// except that 0x7F is sent as '\n', and padding bytes come from 0x20..0x3F:
// every byte on the wire is printable ASCII or '\n'. In the lowEntropy
// layout they are the bytes of the original Sudoku's entropy layout, the
// hint v<<5|p and the padding 0x10..0x17 and 0x80..0x87. Both ends know the
// layout from their configuration, so the stream need not announce it.

var errASCII = errors.New("tsudoku: malformed ASCII stream")

// hintSet holds the bytes of a layout. A hint is indexed by cell<<2|v.
type hintSet struct {
	hint [64]byte
	pad  [32]byte  // drawn from by 5 random bits
	of   [256]byte // byte -> hint, isPad or notHint
}

const (
	isPad   = 64
	notHint = 0xFF
)

var hintSets [2]hintSet

func init() {
	for l := range hintSets {
		h := &hintSets[l]
		for i := range 64 {
			cell, v := byte(i>>2), byte(i&3)
			if l == int(dense) {
				h.hint[i] = 0x40 | v<<4 | cell
				h.pad[i&31] = 0x20 | byte(i&31)
			} else {
				h.hint[i] = v<<5 | cell
				h.pad[i&31] = 0x10<<(3*(i>>3&1)) | byte(i&7)
			}
		}
		for b := range h.of {
			h.of[b] = notHint
		}
		for i, b := range h.hint {
			h.of[b] = byte(i)
		}
		for _, b := range h.pad {
			h.of[b] = isPad
		}
	}
	d := &hintSets[dense]
	d.hint[63], d.of['\n'] = '\n', 63 // 0x7F goes as '\n', and reads as itself too
}

type gridSet [5]uint64 // bit g set for grid index g

var (
	// hintGrids[cell<<2|v] is the set of grids with value v at cell.
	hintGrids [64]gridSet
	// puzzles[puzzleStart[g]:puzzleStart[g+1]] are the hint quadruples
	// (one cell<<2|v per byte, ascending cell) that identify grid g
	// uniquely.
	puzzles     []uint32
	puzzleStart [289]uint32
)

// puzzleCount is len(puzzles), so that init allocates them once.
const puzzleCount = 25728

func init() {
	for g, grid := range allGrids {
		for c, v := range grid {
			hintGrids[c<<2|int(v)][g>>6] |= 1 << (g & 63)
		}
	}
	// Renaming the values of a grid gives a grid, and keeps the cells any
	// two grids agree on: the cells that tell a grid apart are those of its
	// class up to renaming. So 12 classes are searched rather than 288
	// grids, each keyed by its grid renamed to begin 0, 1, 2, 3.
	quads := make(map[board][]uint16, 12)
	puzzles = make([]uint32, 0, puzzleCount)
	for g, grid := range allGrids {
		var name [4]uint8
		for i, v := range grid[:4] {
			name[v] = uint8(i)
		}
		var key board
		for c, v := range grid {
			key[c] = name[v]
		}
		qs, ok := quads[key]
		if !ok {
			qs = quadsOf(&grid)
			quads[key] = qs
		}
		puzzleStart[g] = uint32(len(puzzles))
		for _, q := range qs {
			var p uint32
			for i := range 4 {
				c := uint8(q >> (4 * i) & 15)
				p |= uint32(c<<2|grid[c]) << (8 * i)
			}
			puzzles = append(puzzles, p)
		}
	}
	puzzleStart[288] = uint32(len(puzzles))
}

// quadsOf returns the cells a < b < c < d, as a | b<<4 | c<<8 | d<<12 in
// ascending order, whose values tell grid apart from every other grid.
func quadsOf(grid *board) (qs []uint16) {
	for a := uint8(0); a < 16; a++ {
		for b := a + 1; b < 16; b++ {
			for c := b + 1; c < 16; c++ {
				for d := c + 1; d < 16; d++ {
					s := hintGrids[a<<2|grid[a]]
					for _, x := range [3]uint8{b, c, d} {
						s = s.and(&hintGrids[x<<2|grid[x]])
					}
					if s.count() == 1 {
						qs = append(qs, uint16(a)|uint16(b)<<4|uint16(c)<<8|uint16(d)<<12)
					}
				}
			}
		}
	}
	return qs
}

func (s gridSet) and(t *gridSet) gridSet {
	for i := range s {
		s[i] &= t[i]
	}
	return s
}

func (s *gridSet) count() int {
	n := 0
	for _, w := range s {
		n += bits.OnesCount64(w)
	}
	return n
}

// An asciiTable holds one keyed byte<->grid mapping; it is immutable and may be
// shared by any number of encoders and decoders.
type asciiTable struct {
	grid   [256]uint16 // byte -> grid index
	byteOf [288]int16  // grid index -> byte, or -1
}

// newASCII derives the mapping from key; label separates independent
// mappings under one key, such as the two directions.
func newASCII(key []byte, label string) *asciiTable {
	a := new(asciiTable)
	for i := range a.byteOf {
		a.byteOf[i] = -1
	}
	for b, g := range newStream(key, label).perm(288)[:256] {
		a.grid[b] = uint16(g)
		a.byteOf[g] = int16(b)
	}
	return a
}

// asciiEncoder appends encoded bytes with padding at a fixed ratio to hints.
type asciiEncoder struct {
	a   *asciiTable
	h   *hintSet
	r   rng
	pad padder
}

func (a *asciiTable) newEncoder(l layout, paddingRate float64) *asciiEncoder {
	e := &asciiEncoder{a: a, h: &hintSets[l]}
	var x uint64
	e.r, x = newRNG().next()
	e.pad = newPadder(paddingRate, x)
	return e
}

func (e *asciiEncoder) Append(dst, p []byte) []byte {
	for _, b := range p {
		g := e.a.grid[b]
		var x uint64
		e.r, x = e.r.next()
		lo, hi := puzzleStart[g], puzzleStart[g+1]
		q := puzzles[lo+uint32(below(x, int(hi-lo)))]
		h := [4]byte{e.h.hint[q&63], e.h.hint[q>>8&63], e.h.hint[q>>16&63], e.h.hint[q>>24&63]}
		for i := 3; i > 0; i-- { // shuffle hints with spare bits of x
			j := int(x&0xff) % (i + 1)
			x >>= 8
			h[i], h[j] = h[j], h[i]
		}
		for _, c := range h {
			for e.pad.gap() == 0 {
				var x uint64
				e.r, x = e.r.next()
				e.pad = e.pad.spent(x)
				dst = append(dst, e.h.pad[x&31])
			}
			e.pad = e.pad.passed(1)
			dst = append(dst, c)
		}
	}
	return dst
}

// asciiDecoder is the streaming inverse of asciiEncoder.
type asciiDecoder struct {
	a    *asciiTable
	of   *[256]byte
	set  gridSet
	hint int
}

func (a *asciiTable) newDecoder(l layout) *asciiDecoder {
	return &asciiDecoder{a: a, of: &hintSets[l].of}
}

// Decode decodes from src into dst until dst is full or src is used up and
// returns the bytes written and consumed. Bytes past the last one consumed
// belong to whatever follows the ASCII stream.
func (d *asciiDecoder) Decode(dst, src []byte) (n, used int, err error) {
	for used < len(src) && n < len(dst) {
		c := d.of[src[used]]
		used++
		if c == isPad {
			continue
		}
		if c == notHint {
			return n, used, errASCII
		}
		h := &hintGrids[c&63]
		if d.hint == 0 {
			d.set = *h
		} else {
			d.set = d.set.and(h)
		}
		if d.hint++; d.hint < 4 {
			continue
		}
		d.hint = 0
		g := -1
		for i, w := range d.set {
			if w != 0 {
				if g >= 0 || w&(w-1) != 0 {
					return n, used, errASCII
				}
				g = i<<6 | bits.TrailingZeros64(w)
			}
		}
		if g < 0 || d.a.byteOf[g] < 0 {
			return n, used, errASCII
		}
		dst[n] = byte(d.a.byteOf[g])
		n++
	}
	return n, used, nil
}
