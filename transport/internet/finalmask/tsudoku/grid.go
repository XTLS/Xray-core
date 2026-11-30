package tsudoku

type Grid [16]uint8

var Grids = enumerate()

func enumerate() []Grid {
	out := make([]Grid, 0, 288)
	var g Grid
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

func fits(g *Grid, i int, v uint8) bool {
	r, c := i/4, i%4
	for k := 0; k < i; k++ {
		kr, kc := k/4, k%4
		if g[k] == v && (kr == r || kc == c || (kr/2 == r/2 && kc/2 == c/2)) {
			return false
		}
	}
	return true
}
