package tsudoku

import "math"

type padder struct {
	due  int64
	u    int64
	inv  int64
	rate int64
}

func newPadder(rate float64, x uint64) padder {
	if rate < 0 {
		rate = 0
	}
	if rate > 1 {
		rate = 1
	}
	p := padder{rate: int64(rate*65536 + 0.5)}
	if p.rate > 0 {
		p.inv = (1<<32 + p.rate - 1) / p.rate
	}
	p.u = 1 + int64(x>>48)
	p.due = p.u * p.inv
	return p
}

func (p padder) gap() int {
	if p.inv == 0 {
		return math.MaxInt
	}
	return int((max(p.due, 0) + 1<<32 - 1) >> 32)
}

func (p padder) passed(n int) padder {
	p.due -= int64(n) << 32
	return p
}

func (p padder) spent(x uint64) padder {
	u := 1 + int64(x>>48)
	p.due = min(p.due+(1<<16+u-p.u)*p.inv, (1<<16+u)*p.inv)
	p.u = u
	return p
}
