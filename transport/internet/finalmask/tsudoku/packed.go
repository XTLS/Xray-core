package tsudoku

import (
	"encoding/binary"
	"slices"
)

const EpochSymbols = 1 << 14

var Templates = [32][5]uint8{
	{0, 1, 4, 10, 15},
	{0, 1, 4, 11, 14},
	{0, 1, 5, 10, 15},
	{0, 1, 5, 11, 14},
	{0, 4, 5, 10, 15},
	{0, 4, 5, 11, 14},
	{0, 5, 10, 11, 14},
	{0, 5, 10, 11, 15},
	{0, 5, 10, 14, 15},
	{0, 5, 11, 14, 15},
	{1, 4, 5, 10, 15},
	{1, 4, 5, 11, 14},
	{1, 4, 10, 11, 14},
	{1, 4, 10, 11, 15},
	{1, 4, 10, 14, 15},
	{1, 4, 11, 14, 15},
	{2, 3, 6, 8, 13},
	{2, 3, 6, 9, 12},
	{2, 3, 7, 8, 13},
	{2, 3, 7, 9, 12},
	{2, 6, 7, 8, 13},
	{2, 6, 7, 9, 12},
	{2, 7, 8, 9, 12},
	{2, 7, 8, 9, 13},
	{2, 7, 8, 12, 13},
	{2, 7, 9, 12, 13},
	{3, 6, 7, 8, 13},
	{3, 6, 7, 9, 12},
	{3, 6, 8, 9, 12},
	{3, 6, 8, 9, 13},
	{3, 6, 8, 12, 13},
	{3, 6, 9, 12, 13},
}

func project(g *Grid, t *[5]uint8) uint16 {
	return uint16(g[t[0]]) | uint16(g[t[1]])<<2 | uint16(g[t[2]])<<4 |
		uint16(g[t[3]])<<6 | uint16(g[t[4]])<<8
}

var (
	projected [32][288]uint16
	nonGrid   [32][736]uint16
	gridOf    [32][1024]uint16
)

func init() {
	for t := range Templates {
		for w := range gridOf[t] {
			gridOf[t][w] = 288
		}
		for g := range Grids {
			w := project(&Grids[g], &Templates[t])
			projected[t][g] = w
			gridOf[t][w] = uint16(g)
		}
		n := 0
		for w, g := range gridOf[t] {
			if g == 288 {
				nonGrid[t][n] = uint16(w)
				n++
			}
		}
	}
}

type Dir uint8

const (
	Up Dir = iota
	Down
)

type Keys struct {
	Up   []byte
	Down []byte
}

func (k Keys) of(d Dir) []byte {
	if d == Up {
		return k.Up
	}
	return k.Down
}

func (k Keys) mapping(d Dir, label string) (grid [288]uint16) {
	s := NewStream(k.of(d), label+[...]string{" up", " down"}[d])
	for i, g := range s.Perm(288) {
		grid[i] = uint16(g)
	}
	return
}

type templates struct {
	s   *Stream
	dir Dir
}

func (t templates) next() int {
	up := t.s.Intn(32)
	down := (up + 1 + t.s.Intn(31)) % 32
	if t.dir == Up {
		return up
	}
	return down
}

func (k Keys) templates(d Dir, label string) templates {
	return templates{NewStream(k.Up, label+" templates"), d}
}

type PackedEncoder struct {
	grid [288]uint16
	ts   templates
	enc  [256]uint16
	pool [768]uint16
	left int
	r    rng
	pd   padder
}

func NewPackedEncoder(k Keys, d Dir, paddingRate float64) *PackedEncoder {
	e := &PackedEncoder{
		grid: k.mapping(d, "tsudoku packed"),
		ts:   k.templates(d, "tsudoku packed"),
	}
	var x uint64
	e.r, x = newRNG().next()
	e.pd = newPadder(paddingRate, x)
	e.rotate()
	return e
}

func (e *PackedEncoder) rotate() {
	t := e.ts.next()
	p := &projected[t]
	for b, g := range e.grid[:256] {
		e.enc[b] = p[g]
	}
	copy(e.pool[:], nonGrid[t][:])
	for i, g := range e.grid[256:] {
		e.pool[736+i] = p[g]
	}
	e.left = EpochSymbols
}

const chunk = 256

func (e *PackedEncoder) Append(dst, p []byte) []byte {
	n := len(p) + int(int64(len(p))*e.pd.rate>>16) + 6
	w := len(dst)
	dst = slices.Grow(dst, (n+3)/4*5+8)
	buf := dst[:cap(dst)]

	if e.pd.rate == 0 {
		left := e.left
		for ; len(p) >= 4; p = p[4:] {
			binary.LittleEndian.PutUint64(buf[w:],
				uint64(e.enc[p[0]])|uint64(e.enc[p[1]])<<10|
					uint64(e.enc[p[2]])<<20|uint64(e.enc[p[3]])<<30)
			w += 5
			if left -= 4; left == 0 {
				e.rotate()
				left = EpochSymbols
			}
		}
		e.left = left
	}

	var sym [chunk]uint16
	pd, r, enc := e.pd, e.r, &e.enc
	for len(p) > 0 {
		limit := min(chunk, e.left)
		var before [chunk]uint8
		n, m, at := 0, 0, 0
		for {
			n = min(len(p), limit-m)
			k := at + min(pd.gap(), n-at)
			if k >= n && !(n == len(p) && (n+m)%4 != 0) {
				break
			}
			pd, at = pd.passed(k-at), k
			var x uint64
			r, x = r.next()
			pd = pd.spent(x)
			sym[(k+m)&(chunk-1)] = e.pool[(x&0xffffffff)*768>>32]
			before[k&(chunk-1)]++
			m++
		}
		pd = pd.passed(n - at)
		shift := 0
		for j, b := range p[:n] {
			shift += int(before[j&(chunk-1)])
			sym[(j+shift)&(chunk-1)] = enc[b]
		}
		p = p[n:]
		for i := 0; i < n+m; i += 4 {
			binary.LittleEndian.PutUint64(buf[w:],
				uint64(sym[i])|uint64(sym[i+1])<<10|
					uint64(sym[i+2])<<20|uint64(sym[i+3])<<30)
			w += 5
		}
		if e.left -= n + m; e.left == 0 {
			e.rotate()
		}
	}
	e.pd, e.r = pd, r
	return dst[:w]
}

type PackedDecoder struct {
	grid [288]uint16
	ts   templates
	dec  [1024]int16
	left int
}

func NewPackedDecoder(k Keys, d Dir) *PackedDecoder {
	dec := &PackedDecoder{
		grid: k.mapping(d, "tsudoku packed"),
		ts:   k.templates(d, "tsudoku packed"),
	}
	dec.rotate()
	return dec
}

func (d *PackedDecoder) rotate() {
	t := d.ts.next()
	for i := range d.dec {
		d.dec[i] = -1
	}
	p := &projected[t]
	for b, g := range d.grid[:256] {
		d.dec[p[g]] = int16(b)
	}
	d.left = EpochSymbols
}

func (d *PackedDecoder) Decode(dst, src []byte) int {
	dec, left, j := &d.dec, d.left, 0
	for ; len(src) >= 5; src = src[5:] {
		x := uint64(src[0]) | uint64(src[1])<<8 | uint64(src[2])<<16 |
			uint64(src[3])<<24 | uint64(src[4])<<32
		o := dst[j : j+4 : j+4]
		v := dec[x&1023]
		o[0] = byte(v)
		n := 1 + int(v>>15)
		v = dec[x>>10&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[x>>20&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[x>>30&1023]
		o[n&3] = byte(v)
		j += n + 1 + int(v>>15)
		if left -= 4; left == 0 {
			d.rotate()
			left = EpochSymbols
		}
	}
	d.left = left
	return j
}
