package fec

import "sync"

// RFC 6330, table 2. The implementation is restricted to small mKCP groups.
type rqParam struct{ k, j, s, h, w int }

func rqRand(y uint32, i byte, m int) int {
	var v uint32
	for n := range 4 {
		v ^= rqRandom[n][byte(y)+i]
		y >>= 8
	}
	return int(v % uint32(m))
}

// Tuple and Enc, sections 5.3.5.3-4. Visit LT and PI indices without
// allocating an intermediate tuple or constructing a dense encoding row.
func (q rqParam) visit(x uint32, emit func(int)) {
	p := q.k + q.s + q.h - q.w
	p1 := p
	for !prime(p1) {
		p1++
	}
	y := uint32(10267*(q.j+1)) + x*uint32((53591+997*q.j)|1)
	v := rqRand(y, 0, 1<<20)
	d := 1
	for rqDegrees[d] <= v {
		d++
	}
	d = min(d, q.w-2)
	a, b := 1+rqRand(y, 1, q.w-1), rqRand(y, 2, q.w)
	for range d {
		emit(b)
		b = (b + a) % q.w
	}
	d1 := 2
	if d < 4 {
		d1 += rqRand(x, 3, 2)
	}
	a, b = 1+rqRand(x, 4, p1-1), rqRand(x, 5, p1)
	for range d1 {
		for b >= p {
			b = (b + a) % p1
		}
		emit(q.w + b)
		b = (b + a) % p1
	}
}

func prime(n int) bool {
	for i := 2; i*i <= n; i++ {
		if n%i == 0 {
			return false
		}
	}
	return n >= 2
}

// Solve for the intermediate symbols of a K' x K' identity block once.
// Applying Enc to these coefficients is equivalent to applying it to the
// intermediate symbols of every data block. Padded columns are never sent.
func (q rqParam) basis() [][]byte {
	l := q.k + q.s + q.h
	p, b := l-q.w, q.w-q.s
	rows := make([]gfRow, l)
	for i := range rows {
		rows[i] = gfRow{make([]byte, l), make([]byte, q.k)}
	}
	for j := range b {
		step := 1 + j/q.s
		for t := range 3 {
			rows[(j+t*step)%q.s].coeff[j] ^= 1
		}
	}
	for i := range q.s {
		r := rows[i].coeff
		r[b+i], r[q.w+i%p], r[q.w+(i+1)%p] = 1, 1, 1
	}
	// HDPC: multiply MT by the lower triangular GAMMA with a
	// right-to-left recurrence, then append I_H.
	last := q.k + q.s - 1
	for i := range q.h {
		r := rows[q.s+i].coeff
		r[last+1+i] = 1
		r[last] = gfExp[i]
	}
	for j := last - 1; j >= 0; j-- {
		u := rqRand(uint32(j+1), 6, q.h)
		v := (u + rqRand(uint32(j+1), 7, q.h-1) + 1) % q.h
		for i := range q.h {
			r := rows[q.s+i].coeff
			r[j] = gfMul(2, r[j+1])
			if i == u || i == v {
				r[j] ^= 1
			}
		}
	}
	for x := range q.k {
		r := rows[q.s+q.h+x]
		r.val[x] = 1
		q.visit(uint32(x), func(i int) { r.coeff[i] ^= 1 })
	}
	values, ok := gaussSolve(rows, l, q.k)
	if !ok {
		return nil
	}
	return values
}

// Bounded by the number of standardized parameter sets, not peer IDs.
var bases [len(rqParams)]struct {
	sync.Once
	basis [][]byte
}

type fountain struct {
	q     rqParam
	basis [][]byte
	k     int
}

func (f *fountain) row(repair int) []byte {
	row := make([]byte, f.k)
	// Repair ESI K+i maps to ISI K'+i, skipping all padding.
	f.q.visit(uint32(f.q.k+repair), func(i int) { addScaled(row, f.basis[i][:f.k], 1) })
	return row
}

func NewRaptorQ(k, p, mtu int, conv uint16) (*Codec, error) {
	c, err := newCodec(k, p, mtu, conv)
	if err != nil {
		return nil, err
	}
	for i, q := range rqParams {
		if q.k < k {
			continue
		}
		e := &bases[i]
		e.Do(func() { e.basis = q.basis() })
		if e.basis == nil {
			return nil, ErrInvalidConfig
		}
		c.base.Codec = TypeRaptorQ
		c.rq = &fountain{q, e.basis, k}
		c.matrix = make([][]byte, p)
		for r := range p {
			c.matrix[r] = c.rq.row(r)
		}
		return c, nil
	}
	return nil, ErrInvalidConfig
}

// Repair returns an additional fountain symbol using the original source
// block. The caller retains packets, so this does not keep a transmit cache.
func (c *Codec) Repair(id uint32, esi uint16, pkts [][]byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	if c.rq == nil || int(esi) < c.rq.k || len(pkts) == 0 || len(pkts) > c.rq.k {
		return nil, ErrInvalidShard
	}
	data := make([][]byte, len(pkts))
	width := 0
	for i, pkt := range pkts {
		if len(pkt) == 0 || len(pkt) > c.MaxPacketSize() {
			return nil, ErrPayloadLength
		}
		data[i] = symbol(pkt)
		width = max(width, len(data[i]))
	}
	h := c.base
	h.GroupID, h.Repair, h.ShardIndex, h.RealCount = id, true, esi, uint8(len(pkts))
	return frame(h, combine(c.rq.row(int(esi)-c.rq.k), data, width)), nil
}
