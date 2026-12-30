package tsudoku

import "math"

// padder places padding units among data units so that padding = rate x
// data over any long run. Pad m is due once the data reaches (m + u_m) /
// rate units, with u_m uniform on (0, 1]: every pad falls at a random point
// of its own window, so placement is random yet the count never drifts.
// Pads forced by alignment count as pads too, but may not run the credit
// more than one pad into debt, so the ratio stays exact whenever forced
// padding stays below the rate. Randomness is drawn per pad, not per data
// unit.
//
// Methods take and return values so that hot loops keep a padder in
// registers.
type padder struct {
	due  int64 // data units until the next pad is due, 32.32 fixed point
	u    int64 // u of the next pad, 16.16
	inv  int64 // 1 / rate, 16.16 x 32.32; 0 when the rate is 0
	rate int64 // 16.16
}

// newPadder clamps rate to [0, 1], more padding than data being of no use,
// and takes the first u from the random x.
func newPadder(rate float64, x uint64) padder {
	p := padder{rate: int64(min(max(rate, 0), 1)*65536 + 0.5)}
	if p.rate > 0 {
		p.inv = (1<<32 + p.rate - 1) / p.rate
	}
	p.u = 1 + int64(x>>48)
	p.due = p.u * p.inv
	return p
}

// gap returns how many data units may pass before the next pad is due.
func (p padder) gap() int {
	if p.inv == 0 {
		return math.MaxInt
	}
	return int((max(p.due, 0) + 1<<32 - 1) >> 32)
}

// passed accounts for n data units. (With rate 0, due is never read.)
func (p padder) passed(n int) padder {
	p.due -= int64(n) << 32
	return p
}

// spent accounts for one pad, taking the next u from the top 16 bits of
// the random x; callers may use the low 32 bits to pick the pad.
func (p padder) spent(x uint64) padder {
	u := 1 + int64(x>>48)
	p.due = min(p.due+(1<<16+u-p.u)*p.inv, (1<<16+u)*p.inv)
	p.u = u
	return p
}
