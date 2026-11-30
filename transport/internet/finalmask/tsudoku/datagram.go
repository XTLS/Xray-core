package tsudoku

import (
	"encoding/binary"
	"errors"
	"slices"
)

var errDatagram = errors.New("tsudoku: bad datagram")

type Datagrams struct {
	grid   [288]uint16
	byteOf [289]int16
	base   int
	sel    [256]int
}

func NewDatagrams(k Keys, d Dir) *Datagrams {
	dg := &Datagrams{grid: k.mapping(d, "tsudoku datagram")}
	for i := range dg.byteOf {
		dg.byteOf[i] = -1
	}
	for b, g := range dg.grid[:256] {
		dg.byteOf[g] = int16(b)
	}
	ts := k.templates(d, "tsudoku datagram")
	dg.base = ts.next()
	for i := range dg.sel {
		dg.sel[i] = ts.next()
	}
	return dg
}

type DatagramEncoder struct {
	d  *Datagrams
	r  rng
	pd padder
}

func (d *Datagrams) NewEncoder(paddingRate float64) *DatagramEncoder {
	e := &DatagramEncoder{d: d}
	var x uint64
	e.r, x = newRNG().next()
	e.pd = newPadder(paddingRate, x)
	return e
}

func (e *DatagramEncoder) Append(dst, p []byte) []byte {
	d, r, pd := e.d, e.r, e.pd
	var x uint64
	r, x = r.next()
	t := d.sel[byte(x)]
	proj, grid := &projected[t], &d.grid
	n := 7 + len(p) + int(int64(len(p))*pd.rate>>16)
	w := len(dst)
	dst = slices.Grow(dst, (n+3)/4*5+8)
	buf := dst[:cap(dst)]
	acc, m := uint64(projected[d.base][grid[byte(x)]]), 1
	for {
		k := min(pd.gap(), len(p))
		pd = pd.passed(k)
		q := p[:k]
		p = p[k:]
		for ; m != 0 && len(q) > 0; q = q[1:] {
			acc |= uint64(proj[grid[q[0]]]) << (10 * m)
			if m++; m == 4 {
				binary.LittleEndian.PutUint64(buf[w:], acc)
				w += 5
				acc, m = 0, 0
			}
		}
		for ; len(q) >= 4; q = q[4:] {
			binary.LittleEndian.PutUint64(buf[w:],
				uint64(proj[grid[q[0]]])|uint64(proj[grid[q[1]]])<<10|
					uint64(proj[grid[q[2]]])<<20|uint64(proj[grid[q[3]]])<<30)
			w += 5
		}
		for _, b := range q {
			acc |= uint64(proj[grid[b]]) << (10 * m)
			m++
		}
		if len(p) == 0 && m == 0 {
			break
		}
		r, x = r.next()
		pd = pd.spent(x)
		var s uint16
		if i := (x & 0xffffffff) * 768 >> 32; i < 736 {
			s = nonGrid[t][i]
		} else {
			s = proj[grid[256+i-736]]
		}
		acc |= uint64(s) << (10 * m)
		if m++; m == 4 {
			binary.LittleEndian.PutUint64(buf[w:], acc)
			w += 5
			acc, m = 0, 0
		}
	}
	e.r, e.pd = r, pd
	return dst[:w]
}

func (d *Datagrams) Decode(dst, src []byte) (int, error) {
	if len(src) == 0 || len(src)%5 != 0 {
		return 0, errDatagram
	}
	sel := d.byteOf[gridOf[d.base][uint16(src[0])|uint16(src[1]&3)<<8]]
	if sel < 0 {
		return 0, errDatagram
	}
	tab, byteOf := &gridOf[d.sel[sel]], &d.byteOf
	x := uint64(src[1])>>2 | uint64(src[2])<<6 | uint64(src[3])<<14 | uint64(src[4])<<22
	j := 0
	for range 3 {
		v := byteOf[tab[x&1023]]
		dst[j] = byte(v)
		j += 1 + int(v>>15)
		x >>= 10
	}
	for src = src[5:]; len(src) >= 5; src = src[5:] {
		x := uint64(src[0]) | uint64(src[1])<<8 | uint64(src[2])<<16 |
			uint64(src[3])<<24 | uint64(src[4])<<32
		o := dst[j : j+4 : j+4]
		v := byteOf[tab[x&1023]]
		o[0] = byte(v)
		n := 1 + int(v>>15)
		v = byteOf[tab[x>>10&1023]]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = byteOf[tab[x>>20&1023]]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = byteOf[tab[x>>30&1023]]
		o[n&3] = byte(v)
		j += n + 1 + int(v>>15)
	}
	return j, nil
}
