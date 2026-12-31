package encoding

import (
	"encoding/binary"
	"slices"

	"github.com/klauspost/reedsolomon"
)

// A repair is a linear combination of packets, its sources, over GF(256) with the polynomial 0x11D (section
// 5.5). For this each source is preceded by its length in two bytes, and padded with zeros to the length of
// the longest. As many repairs as there are missing sources are enough to rebuild these, except for about one
// case in 200, where the repairs are linearly dependent and one more is needed.

// lengthSize is the size of the length that precedes a source.
const lengthSize = 2

// RepairOverhead is the difference in size between a repair and its longest source.
const RepairOverhead = lengthSize

var field reedsolomon.LowLevel

// Coefficients fills c with the coefficients for a seed, one for each source.
type Coefficients func(c []byte, seed uint32)

// StripeCoefficients are used for the repairs of stripes, and in sections 3.7 and 5.12.
func StripeCoefficients(c []byte, seed uint32) {
	const golden = 0x9e3779b97f4a7c15
	x := uint64(seed) * golden
	var eight [8]byte
	for len(c) > 0 {
		x += golden
		z := x
		z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
		z = (z ^ z>>27) * 0x94d049bb133111eb
		binary.LittleEndian.PutUint64(eight[:], z^z>>31)
		n := copy(c, eight[:])
		noZeroes(c[:n])
		c = c[n:]
	}
}

// pieceCoefficients are used in section 5.5.
func pieceCoefficients(c []byte, seed uint32) {
	s := uint64(seed)<<1 | 1
	for i := range c {
		s ^= s << 13
		s ^= s >> 7
		s ^= s << 17
		c[i] = byte(s)
	}
	noZeroes(c)
}

func noZeroes(c []byte) {
	for i := range c {
		c[i] = max(c[i], 1)
	}
}

// RepairSeed returns the seed of a repair by its index in a generation (section 5.11). For stripes the
// generation is 0.
func RepairSeed(generation, index uint32) uint32 {
	z := uint64(generation)<<32 | uint64(index)
	z = (z ^ z>>33) * 0xff51afd7ed558ccd
	z = (z ^ z>>33) * 0xc4ceb9fe1a85ec53
	return uint32(z ^ z>>33)
}

// addSource adds a source, multiplied by c, to a repair.
func addSource(repair, source []byte, c byte) {
	var length [lengthSize]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(source)))
	field.GalMulSliceXor(c, length[:], repair[:lengthSize])
	field.GalMulSliceXor(c, source, repair[lengthSize:])
}

// repairSize returns the size of the repairs of some sources.
func repairSize(sources [][]byte) int {
	longest := 0
	for _, s := range sources {
		longest = max(longest, len(s))
	}
	return lengthSize + longest
}

// AppendRepair appends the repair of some sources for a seed.
func AppendRepair(b []byte, sources [][]byte, seed uint32, coefficients Coefficients) []byte {
	start := len(b)
	b = append(b, make([]byte, repairSize(sources))...)
	c := make([]byte, len(sources))
	coefficients(c, seed)
	for i, s := range sources {
		addSource(b[start:], s, c[i])
	}
	return b
}

// Repair is a repair that has been received.
type Repair struct {
	Seed uint32
	Data []byte
}

// Rebuild recovers the missing sources, which are nil, from repairs of the same size. It returns false and
// changes nothing if the repairs are not sufficient.
func Rebuild(sources [][]byte, repairs []Repair, coefficients Coefficients) bool {
	var missing []int
	for i, s := range sources {
		if s == nil {
			missing = append(missing, i)
		}
	}
	if len(missing) == 0 {
		return true
	}
	if len(repairs) < len(missing) || len(repairs[0].Data) < lengthSize {
		return false
	}
	size := len(repairs[0].Data)
	for _, s := range sources {
		if lengthSize+len(s) > size {
			return false
		}
	}

	picked, rows, inverse := independent(len(sources), missing, repairs, coefficients)
	if picked == nil {
		return false
	}

	// Subtract the known sources from the repairs.
	rest := make([][]byte, len(picked))
	for r, p := range picked {
		rest[r] = slices.Clone(repairs[p].Data)
		for i, s := range sources {
			if s != nil {
				addSource(rest[r], s, rows[r][i])
			}
		}
	}
	rebuilt := make([][]byte, len(missing))
	for m := range missing {
		b := make([]byte, size)
		for r := range rest {
			field.GalMulSliceXor(inverse[m][r], rest[r], b)
		}
		length := int(binary.BigEndian.Uint16(b))
		if lengthSize+length > size {
			return false
		}
		rebuilt[m] = b[lengthSize:][:length:length]
	}
	for m, i := range missing {
		sources[i] = rebuilt[m]
	}
	return true
}

// independent selects as many linearly independent repairs as there are missing sources. It returns their
// coefficients, and the inverse of the matrix formed by the coefficients of the missing sources (Gauss-Jordan
// elimination).
func independent(n int, missing []int, repairs []Repair, coefficients Coefficients) (picked []int, rows, inverse [][]byte) {
	size := len(missing)
	var (
		reduced = make([][]byte, 0, size) // the rows of the matrix, reduced so far
		made    = make([][]byte, 0, size) // the combinations of the original rows that they are
		pivot   = make([]int, 0, size)
	)
	for r := range repairs {
		c := make([]byte, n)
		coefficients(c, repairs[r].Seed)
		row, by := make([]byte, size), make([]byte, size)
		for m, i := range missing {
			row[m] = c[i]
		}
		by[len(picked)] = 1
		for p, other := range reduced {
			if f := row[pivot[p]]; f != 0 {
				field.GalMulSliceXor(f, other, row)
				field.GalMulSliceXor(f, made[p], by)
			}
		}
		at := slices.IndexFunc(row, func(v byte) bool { return v != 0 })
		if at < 0 {
			continue // linearly dependent on the others
		}
		scale := reedsolomon.Inv(row[at])
		field.GalMulSlice(scale, slices.Clone(row), row)
		field.GalMulSlice(scale, slices.Clone(by), by)
		for p, other := range reduced {
			if f := other[at]; f != 0 {
				field.GalMulSliceXor(f, row, other)
				field.GalMulSliceXor(f, by, made[p])
			}
		}
		picked, rows = append(picked, r), append(rows, c)
		reduced, made, pivot = append(reduced, row), append(made, by), append(pivot, at)
		if len(picked) == size {
			inverse = make([][]byte, size)
			for p, at := range pivot {
				inverse[at] = made[p]
			}
			return picked, rows, inverse
		}
	}
	return nil, nil, nil
}
