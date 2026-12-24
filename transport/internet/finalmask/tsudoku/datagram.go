package tsudoku

import (
	"encoding/binary"
	"errors"
	"slices"
)

// Datagram codec (UDP masks). A datagram is whole groups of packed symbols
// in the direction's layout, and decodes on its own, whatever was lost or
// reordered before it. Its first symbol is the selector: a plaintext byte s
// under the direction's base template, which picks template s of a
// 256-entry table drawn after it for the rest of the datagram. Padding is
// placed as in the packed codec and ends every datagram on a whole group.

const datagramLabel = "tsudoku datagram"

var errDatagram = errors.New("tsudoku: bad datagram")

// datagrams holds the tables of one direction. It is immutable, so safe
// for concurrent use.
type datagrams struct {
	grid   [288]uint16 // byte -> grid index; the last 32 grids carry no byte
	byteOf [289]int16  // grid index -> byte, or -1; 288 stands for no grid
	base   int         // template of the selector
	sel    [256]int    // selector -> template of the rest
	layout layout
}

// newDatagrams returns the tables of key in layout l.
func newDatagrams(key []byte, l layout) *datagrams {
	dg := &datagrams{grid: mapping(key, datagramLabel), layout: l}
	for i := range dg.byteOf {
		dg.byteOf[i] = -1
	}
	for b, g := range dg.grid[:256] {
		dg.byteOf[g] = int16(b)
	}
	ts := newTemplates(key, datagramLabel)
	dg.base = ts.next()
	for i := range dg.sel {
		dg.sel[i] = ts.next()
	}
	return dg
}

// datagramEncoder encodes datagrams of one direction. It is not safe for
// concurrent use.
type datagramEncoder struct {
	d  *datagrams
	r  rng
	pd padder
}

// newEncoder returns an encoder that adds paddingRate pads per data symbol
// on average; the rate is clamped to [0, 1].
func (d *datagrams) newEncoder(paddingRate float64) *datagramEncoder {
	e := &datagramEncoder{d: d}
	var x uint64
	e.r, x = newRNG().next()
	e.pd = newPadder(paddingRate, x)
	return e
}

// Append encodes p as one datagram after dst.
func (e *datagramEncoder) Append(dst, p []byte) []byte {
	d, r, pd, l := e.d, e.r, e.pd, e.d.layout // in locals, so that they stay in registers
	var x uint64
	r, x = r.next()
	t := d.sel[byte(x)]
	proj, grid, pads := l.symbols(t), &d.grid, l.nonGrid(t)
	// Symbols are the selector, the data, the pads due (at most rate x
	// len(p) + 3) and those that align (at most 3); 8 spare bytes let each
	// group be stored with one 64-bit write.
	n := 7 + len(p) + int(int64(len(p))*pd.rate>>16)
	w := len(dst)
	dst = slices.Grow(dst, (n+3)/4*5+8)
	buf := dst[:cap(dst)]
	acc, m := uint64(l.symbols(d.base)[grid[byte(x)]]), 1 // the open group, and its symbols
	// Groups go on the wire as they are, or through base93 when not dense,
	// spelled out at each store: a helper would be too big to inline, and
	// a call per group would cost the dense layout more than half its speed.
	for {
		// The data up to the next pad: into the open group, then whole
		// groups, then the rest into a new open group.
		k := min(pd.gap(), len(p))
		pd = pd.passed(k)
		q := p[:k]
		p = p[k:]
		for ; m != 0 && len(q) > 0; q = q[1:] {
			acc |= uint64(proj[grid[q[0]]]) << (10 * m)
			if m++; m == 4 {
				if l != dense {
					acc = base93(acc)
				}
				binary.LittleEndian.PutUint64(buf[w:], acc)
				w += 5
				acc, m = 0, 0
			}
		}
		for ; len(q) >= 4; q = q[4:] {
			g := groupVia(grid, proj, q)
			if l != dense {
				g = base93(g)
			}
			binary.LittleEndian.PutUint64(buf[w:], g)
			w += 5
		}
		for _, b := range q {
			acc |= uint64(proj[grid[b]]) << (10 * m)
			m++
		}
		if len(p) == 0 && m == 0 {
			break
		}
		// A pad, due or to end on a whole group.
		r, x = r.next()
		pd = pd.spent(x)
		var s uint16
		if i := int((x & 0xffffffff) * uint64(len(pads)+32) >> 32); i < len(pads) {
			s = pads[i]
		} else {
			s = proj[grid[256+i-len(pads)]]
		}
		acc |= uint64(s) << (10 * m)
		if m++; m == 4 {
			if l != dense {
				acc = base93(acc)
			}
			binary.LittleEndian.PutUint64(buf[w:], acc)
			w += 5
			acc, m = 0, 0
		}
	}
	e.r, e.pd = r, pd
	return dst[:w]
}

// Decode decodes datagram src into dst and returns the number of bytes
// written. dst needs room for len(src)/5*4 - 1 bytes and may be src itself:
// output never overtakes input.
func (d *datagrams) Decode(dst, src []byte) (int, error) {
	if len(src) == 0 || len(src)%5 != 0 {
		return 0, errDatagram
	}
	l, ok := d.layout, true
	var s0, s1, s2, s3 uint64 // the symbols of a group, in their low 10 bits
	if l == dense {
		x := le40(src)
		s0, s1, s2, s3 = x, x>>10, x>>20, x>>30
	} else {
		s0, s1, s2, s3, ok = ranks(number(src))
	}
	sel := d.byteOf[l.grids(d.base)[s0&1023]]
	if !ok || sel < 0 {
		return 0, errDatagram
	}
	tab, byteOf := l.grids(d.sel[sel]), &d.byteOf
	// As in packedDecoder.Decode, padding decodes to -1: write anyway,
	// advance only on data. The first group goes on past the selector.
	j := 0
	for _, s := range [3]uint64{s1, s2, s3} {
		v := byteOf[tab[s&1023]]
		dst[j] = byte(v)
		j += 1 + int(v>>15)
	}
	if l != dense {
		return d.decodeLow(dst, src[5:], j, tab)
	}
	// Each layout has a loop of its own, as the encoders do.
	for src = src[5:]; len(src) >= 5; src = src[5:] {
		x := le40(src)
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

// decodeLow is the loop of Decode for lowEntropy groups, from dst[j:] on,
// under template table tab.
func (d *datagrams) decodeLow(dst, src []byte, j int, tab *[1024]uint16) (int, error) {
	byteOf := &d.byteOf
	for ; len(src) >= 5; src = src[5:] {
		s0, s1, s2, s3, ok := ranks(number(src))
		if !ok {
			return 0, errDatagram
		}
		o := dst[j : j+4 : j+4]
		v := byteOf[tab[s0&1023]]
		o[0] = byte(v)
		n := 1 + int(v>>15)
		v = byteOf[tab[s1&1023]]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = byteOf[tab[s2&1023]]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = byteOf[tab[s3&1023]]
		o[n&3] = byte(v)
		j += n + 1 + int(v>>15)
	}
	return j, nil
}
