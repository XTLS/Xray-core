package fec

// GF(2^8) arithmetic with primitive polynomial x^8+x^4+x^3+x^2+1 (0x11d),
// generator 2. This is the same field used by GoFEC's internal/gf256.

var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfExp[i+255] = byte(x)
		gfLog[byte(x)] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	gfLog[0] = 0
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfInv(a byte) byte {
	if a == 0 {
		return 0
	}
	return gfExp[255-int(gfLog[a])]
}

func gfDiv(a, b byte) byte {
	if b == 0 {
		return 0
	}
	return gfMul(a, gfInv(b))
}

// gfPow returns a^e for e >= 0.
func gfPow(a byte, e int) byte {
	if e == 0 {
		return 1
	}
	if a == 0 {
		return 0
	}
	return gfExp[(int(gfLog[a])*e)%255]
}

// gfMulAdd computes dst[i] ^= src[i] * coeff for i in [0, min(len(dst), len(src))).
// It is the hot loop of encoding and Gaussian elimination.
func gfMulAdd(dst, src []byte, coeff byte) {
	if coeff == 0 {
		return
	}
	n := len(dst)
	if len(src) < n {
		n = len(src)
	}
	if coeff == 1 {
		for i := 0; i < n; i++ {
			dst[i] ^= src[i]
		}
		return
	}
	lt := int(gfLog[coeff])
	for i := 0; i < n; i++ {
		s := src[i]
		if s != 0 {
			dst[i] ^= gfExp[int(gfLog[s])+lt]
		}
	}
}

// gfScale multiplies dst in place by c.
func gfScale(dst []byte, c byte) {
	if c == 1 {
		return
	}
	if c == 0 {
		for i := range dst {
			dst[i] = 0
		}
		return
	}
	lt := int(gfLog[c])
	for i, v := range dst {
		if v != 0 {
			dst[i] = gfExp[int(gfLog[v])+lt]
		}
	}
}

// xorBytes computes dst[i] ^= src[i].
func xorBytes(dst, src []byte) {
	n := len(dst)
	if len(src) < n {
		n = len(src)
	}
	for i := 0; i < n; i++ {
		dst[i] ^= src[i]
	}
}

// gfRow is one linear equation over GF(256): sum(coeff[j]*x[j]) == val.
// coeff is aligned to the unknown list; val has length T.
type gfRow struct {
	coeff []byte
	val   []byte
}

// gaussSolve performs Gauss-Jordan elimination over GF(256).
// It returns the value for each of the u unknowns, or ok=false when the
// system is inconsistent or rank deficient.
func gaussSolve(rows []gfRow, u, t int) ([][]byte, bool) {
	n := len(rows)
	if u == 0 {
		return nil, true
	}
	pivotRow := 0
	pivots := make([]int, u)
	for i := range pivots {
		pivots[i] = -1
	}
	for col := 0; col < u && pivotRow < n; col++ {
		p := -1
		for r := pivotRow; r < n; r++ {
			if rows[r].coeff[col] != 0 {
				p = r
				break
			}
		}
		if p < 0 {
			continue
		}
		if p != pivotRow {
			rows[p], rows[pivotRow] = rows[pivotRow], rows[p]
		}
		pr := &rows[pivotRow]
		if c := pr.coeff[col]; c != 1 {
			inv := gfInv(c)
			for j := col; j < u; j++ {
				pr.coeff[j] = gfMul(pr.coeff[j], inv)
			}
			gfScale(pr.val, inv)
		}
		for r := 0; r < n; r++ {
			if r == pivotRow {
				continue
			}
			c := rows[r].coeff[col]
			if c == 0 {
				continue
			}
			rr := &rows[r]
			for j := col; j < u; j++ {
				rr.coeff[j] ^= gfMul(c, pr.coeff[j])
			}
			gfMulAdd(rr.val, pr.val, c)
		}
		pivots[col] = pivotRow
		pivotRow++
	}
	// Consistency check on the remaining rows.
	for r := pivotRow; r < n; r++ {
		allZero := true
		for j := 0; j < u; j++ {
			if rows[r].coeff[j] != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			for j := 0; j < t; j++ {
				if rows[r].val[j] != 0 {
					return nil, false
				}
			}
		}
	}
	sol := make([][]byte, u)
	for col, pr := range pivots {
		if pr < 0 {
			return nil, false
		}
		sol[col] = rows[pr].val
	}
	return sol, true
}
