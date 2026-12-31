package fec

import (
	"crypto/subtle"
	"math/bits"
)

// An LDPC parity check matrix is [A | I]. Only A is stored. The receiver
// reconstructs the same graph without transmitting coefficients or seeds.
type ldpc [][]byte

// Construct the Tanner graph with progressive edge growth. A check node's
// adjacency mask is the union of all checks sharing a variable with it.
// Expanding a frontier in this projection advances two Tanner graph edges.
func buildLDPC(k, p int) ldpc {
	a := make(ldpc, p)
	for r := range a {
		a[r] = make([]byte, k)
	}
	var adjacent [MaxParityShards]uint64
	var load [MaxParityShards]int
	all := (uint64(1) << p) - 1
	degree := min(p, max(3, (p+k-1)/k))
	for col := range k {
		var selected uint64
		for range degree {
			// Prefer unreachable checks, then the furthest layer. Break
			// ties by check degree and finally by ascending check index.
			seen, frontier := selected, selected
			candidates := all &^ seen
			for frontier != 0 {
				var next uint64
				for f := frontier; f != 0; f &= f - 1 {
					next |= adjacent[bits.TrailingZeros64(f)]
				}
				frontier = next &^ seen
				seen |= frontier
				if seen == all {
					candidates = frontier
					break
				}
				candidates = all &^ seen
			}
			best := bits.TrailingZeros64(candidates)
			for f := candidates; f != 0; f &= f - 1 {
				if r := bits.TrailingZeros64(f); load[r] < load[best] {
					best = r
				}
			}
			selected |= 1 << best
			load[best]++
			// A normalized Cauchy weight on each selected edge prevents
			// identical neighborhoods from producing identical columns.
			// For p=1..3 all edges exist and any p erasures are solvable.
			x := byte(MaxParityShards + col)
			a[best][col] = gfDiv(x, x^byte(best))
		}
		for f := selected; f != 0; f &= f - 1 {
			adjacent[bits.TrailingZeros64(f)] |= selected
		}
	}
	return a
}

func addScaled(dst, src []byte, c byte) {
	if c == 1 {
		// The standard library dispatches XORBytes to vectorized code
		// where available. Passing the same dst as input is supported.
		subtle.XORBytes(dst, dst, src)
	} else if c != 0 {
		gfMulAdd(dst, src, c)
	}
}

func combine(row []byte, data [][]byte, width int) []byte {
	out := make([]byte, width)
	for i, src := range data {
		addScaled(out, src, row[i])
	}
	return out
}

// Peel singleton check nodes (BP on an erasure channel). Remaining rows
// are reduced to just the stopping set before doing dense elimination.
func solve(rows []gfRow, n, width int) ([][]byte, bool) {
	result := make([][]byte, n)
	pending := n
	for pending > 0 {
		before := pending
		for i, row := range rows {
			col := -1
			for j, c := range row.coeff {
				if c == 0 {
					continue
				}
				if col >= 0 {
					col = -1
					break
				}
				col = j
			}
			if col < 0 {
				continue
			}
			gfScale(row.val, gfInv(row.coeff[col]))
			result[col] = row.val
			pending--
			for j, other := range rows {
				if i != j {
					addScaled(other.val, row.val, other.coeff[col])
				}
				other.coeff[col] = 0
			}
			rows[i].val = nil
		}
		if pending == before {
			break
		}
	}
	remaining := rows[:0]
	for _, row := range rows {
		if row.val == nil {
			continue
		}
		compact := row.coeff[:0]
		for j, v := range result {
			if v == nil {
				compact = append(compact, row.coeff[j])
			}
		}
		row.coeff = compact
		remaining = append(remaining, row)
	}
	if pending == 0 {
		for _, row := range remaining {
			if !allZero(row.val) {
				return nil, false
			}
		}
		return result, true
	}
	values, ok := gaussSolve(remaining, pending, width)
	if !ok {
		return nil, false
	}
	for j := range result {
		if result[j] == nil {
			result[j], values = values[0], values[1:]
		}
	}
	return result, true
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
