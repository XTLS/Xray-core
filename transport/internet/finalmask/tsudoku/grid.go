// Package tsudoku is the tsudoku finalmask: 4x4 sudoku codecs wrapped around
// whatever protocol runs inside, keyed by that protocol's own key and
// handshake. See config.go for how the pieces fit.
package tsudoku

// A board is a solved 4x4 sudoku; cell i (row i/4, column i%4) holds 0..3.
type board [16]uint8

// allGrids lists all 288 solved grids in canonical order: depth-first search
// over cells 0..15, trying values 0..3 in ascending order.
var allGrids = enumerate()

func enumerate() []board {
	out := make([]board, 0, 288)
	var g board
	var fill func(i int)
	fill = func(i int) {
		if i == 16 {
			out = append(out, g)
			return
		}
		for v := uint8(0); v < 4; v++ {
			if fits(&g, i, v) {
				g[i] = v
				fill(i + 1)
			}
		}
	}
	fill(0)
	return out
}

// fits reports whether v may go in cell i given cells 0..i-1.
func fits(g *board, i int, v uint8) bool {
	r, c := i/4, i%4
	for k := 0; k < i; k++ {
		kr, kc := k/4, k%4
		if g[k] == v && (kr == r || kc == c || (kr/2 == r/2 && kc/2 == c/2)) {
			return false
		}
	}
	return true
}
