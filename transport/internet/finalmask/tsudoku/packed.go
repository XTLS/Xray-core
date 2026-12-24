package tsudoku

import (
	"errors"
	"slices"
)

// Packed codec (after the first handshakeBytes of a direction, 1.25x). The
// stream is a sequence of symbols, four per 5-byte group as the layout puts
// them.
//
// Plaintext byte b maps to grid grids[perm[b]] (perm keyed per direction)
// and is sent as the five hint values that grid has at the cells of a
// template, T being one of the 32 universal templates (five cells whose
// values tell all 288 grids apart):
//
//	symbol = sum(grid[T[i]] << 2i, i = 0..4)
//
// or, in the lowEntropy layout, as the rank of that symbol.
//
// The template changes every epochSymbols symbols, drawn per epoch from the
// direction's key stream. The symbols that no plaintext byte maps
// to are padding: decoders skip them, which also lets encoders end every
// write on a whole group.

// epochSymbols is the number of symbols, padding included, per epoch.
const epochSymbols = 1 << 14

const packedLabel = "tsudoku packed"

// templateCells lists the 32 universal 5-cell templates in lexicographic order:
// every 5-cell set, in increasing cells, whose projection tells all 288
// grids apart.
var templateCells = [32][5]uint8{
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

func project(g *board, t *[5]uint8) uint16 {
	return uint16(g[t[0]]) | uint16(g[t[1]])<<2 | uint16(g[t[2]])<<4 |
		uint16(g[t[3]])<<6 | uint16(g[t[4]])<<8
}

// Per-template tables shared by all codecs, so that a new epoch costs a
// few hundred table reads rather than recomputing projections.
var (
	projected [32][288]uint16  // grid index -> symbol
	nonGrid   [32][736]uint16  // symbols no grid projects to
	gridOf    [32][1024]uint16 // symbol -> grid index, or 288
)

func init() {
	for t := range templateCells {
		for w := range gridOf[t] {
			gridOf[t][w], ranked[t][w] = 288, 288
		}
		for g := range allGrids {
			w := project(&allGrids[g], &templateCells[t])
			projected[t][g] = w
			gridOf[t][w] = uint16(g)
		}
		n, r := 0, uint16(0)
		for w, g := range gridOf[t] {
			if g == 288 {
				nonGrid[t][n] = uint16(w)
				n++
			} else {
				rankOf[t][g], ranked[t][r] = r, g
				r++
			}
		}
	}
}

// mapping returns the byte -> grid index mapping of key: its first 256
// entries carry bytes, the last 32 are spare grids.
func mapping(key []byte, label string) (grid [288]uint16) {
	for i, g := range newStream(key, label+" grid").perm(288) {
		grid[i] = uint16(g)
	}
	return grid
}

// templates draws a template per epoch, or per datagram selector.
type templates struct{ s *stream }

func newTemplates(key []byte, label string) templates {
	return templates{newStream(key, label+" templates")}
}

func (t templates) next() int { return t.s.intn(32) }

// packedEncoder encodes one direction. It is not safe for concurrent use.
type packedEncoder struct {
	grid   [288]uint16
	ts     templates
	layout layout
	enc    [256]uint16 // byte -> symbol
	pool   [768]uint16 // padding symbols
	pads   int         // of pool in use
	left   int         // symbols left in the epoch
	r      rng
	pd     padder
}

// newPackedEncoder returns the encoder of key in layout l. It adds
// paddingRate pads per data symbol on average; the rate is clamped to
// [0, 1].
func newPackedEncoder(key []byte, l layout, paddingRate float64) *packedEncoder {
	e := &packedEncoder{grid: mapping(key, packedLabel), ts: newTemplates(key, packedLabel), layout: l}
	var x uint64
	e.r, x = newRNG().next()
	e.pd = newPadder(paddingRate, x)
	e.rotate()
	return e
}

func (e *packedEncoder) rotate() {
	t := e.ts.next()
	sym := e.layout.symbols(t)
	for b, g := range e.grid[:256] {
		e.enc[b] = sym[g]
	}
	n := copy(e.pool[:], e.layout.nonGrid(t))
	for i, g := range e.grid[256:] {
		e.pool[n+i] = sym[g]
	}
	e.pads = n + 32
	e.left = epochSymbols
}

// Append encodes p after dst. The output always ends on a whole group, so
// every call is self-contained on the wire.
func (e *packedEncoder) Append(dst, p []byte) []byte { return e.append(dst, p, 0) }

// AppendBlurred is Append followed by a run of 0 to 255 padding symbols,
// uniformly at random: the length of a short write on the wire then says
// little about its content, and lengths that repeat in the plaintext
// (pings, window updates, a TLS handshake inside) no longer repeat on the
// wire. An empty p adds nothing, not even padding.
func (e *packedEncoder) AppendBlurred(dst, p []byte) []byte {
	if len(p) == 0 {
		return dst
	}
	var x uint64
	e.r, x = e.r.next()
	return e.append(dst, p, int(x>>56))
}

// append encodes p after dst, then at least tail pads.
func (e *packedEncoder) append(dst, p []byte, tail int) []byte {
	// Pads due in a call are at most rate x len(p) + 3 (credit carried in
	// plus the -1 floor), and alignment adds at most 3; 8 spare bytes let
	// each group be stored with one 64-bit write.
	n := len(p) + tail + int(int64(len(p))*e.pd.rate>>16) + 6
	w := len(dst)
	dst = slices.Grow(dst, (n+3)/4*5+8)
	buf := dst[:cap(dst)]
	for e.pd.rate == 0 && len(p) >= 4 { // no padding: whole groups straight from p, an epoch at a time
		k := min(len(p), e.left) &^ 3
		w += e.layout.encode(buf[w:], p[:k], &e.enc)
		p = p[k:]
		if e.left -= k; e.left == 0 {
			e.rotate()
		}
	}
	var sym [chunk]uint16
	pd, r, enc, l := e.pd, e.r, &e.enc, e.layout // in locals, so that they stay in registers
	for len(p) > 0 || tail > 0 {
		// A pass fills at most limit symbols, so that neither chunk nor
		// epoch boundaries are crossed. Pads go first, each where it falls
		// due among the next n data bytes, noting how many precede each;
		// then each data byte goes to its index shifted past those pads,
		// without a branch. After the last data byte, pads run until the
		// tail is spent and the group is whole.
		limit := min(chunk, e.left)
		var before [chunk]uint8
		n, m, at := 0, 0, 0 // data bytes and pads in the pass; data passed
		for {
			n = min(len(p), limit-m)
			k := at + min(pd.gap(), n-at)
			if k >= n && !(n == len(p) && ((n+m)%4 != 0 || tail > 0 && n+m < limit)) {
				break // no pad due within the pass, and none owed at its end
			}
			if k == n {
				tail-- // a pad after the data
			}
			pd, at = pd.passed(k-at), k
			var x uint64
			r, x = r.next()
			pd = pd.spent(x)
			// k+m < limit <= chunk: the masks only drop bounds checks.
			sym[(k+m)&(chunk-1)] = e.pool[(x&0xffffffff)*uint64(e.pads)>>32]
			before[k&(chunk-1)]++ // before[n] may wrap: no data byte reads it
			m++
		}
		pd = pd.passed(n - at)
		shift := 0
		for j, b := range p[:n] {
			shift += int(before[j&(chunk-1)])
			sym[(j+shift)&(chunk-1)] = enc[b]
		}
		p = p[n:]
		w += l.pack(buf[w:], sym[:n+m])
		if e.left -= n + m; e.left == 0 {
			e.rotate()
		}
	}
	e.pd, e.r = pd, r
	return dst[:w]
}

// chunk is how many symbols Append stages before packing them into groups:
// a power of two dividing epochSymbols.
const chunk = 256

// errGroup reports bytes that are not a group of the layout.
var errGroup = errors.New("tsudoku: malformed group")

// packedDecoder decodes one direction. It is not safe for concurrent use.
type packedDecoder struct {
	grid   [288]uint16
	ts     templates
	layout layout
	dec    [1024]int16 // symbol -> byte, or -1 for padding
	left   int
}

// newPackedDecoder returns the decoder of key in layout l.
func newPackedDecoder(key []byte, l layout) *packedDecoder {
	dc := &packedDecoder{grid: mapping(key, packedLabel), ts: newTemplates(key, packedLabel), layout: l}
	dc.rotate()
	return dc
}

func (d *packedDecoder) rotate() {
	t := d.ts.next()
	for i := range d.dec {
		d.dec[i] = -1
	}
	sym := d.layout.symbols(t)
	for b, g := range d.grid[:256] {
		d.dec[sym[g]] = int16(b)
	}
	d.left = epochSymbols
}

// Decode decodes the whole groups of src (len(src) must be a multiple of 5)
// into dst and returns the number of bytes written, or errGroup at the
// first group not of the layout. dst may be src itself: output never
// overtakes input, so decoding in place needs no extra buffer.
func (d *packedDecoder) Decode(dst, src []byte) (int, error) {
	// Each layout has a loop of its own, as the encoders do.
	if d.layout == dense {
		return d.decodeDense(dst, src), nil
	}
	return d.decodeLow(dst, src)
}

// decodeDense is Decode for dense groups, which are all valid.
func (d *packedDecoder) decodeDense(dst, src []byte) int {
	dec, left, j := &d.dec, d.left, 0
	for ; len(src) >= 5; src = src[5:] {
		x := le40(src)
		o := dst[j : j+4 : j+4]
		// Padding decodes to -1: write anyway, advance only on data.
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
			left = epochSymbols
		}
	}
	d.left = left
	return j
}

// decodeLow is Decode for lowEntropy groups. Its loop is decodeDense's but
// for how a group is read, and that a group may fail.
func (d *packedDecoder) decodeLow(dst, src []byte) (int, error) {
	dec, left, j := &d.dec, d.left, 0
	for ; len(src) >= 5; src = src[5:] {
		s0, s1, s2, s3, ok := ranks(number(src))
		if !ok {
			d.left = left
			return j, errGroup
		}
		o := dst[j : j+4 : j+4]
		v := dec[s0&1023]
		o[0] = byte(v)
		n := 1 + int(v>>15)
		v = dec[s1&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[s2&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[s3&1023]
		o[n&3] = byte(v)
		j += n + 1 + int(v>>15)
		if left -= 4; left == 0 {
			d.rotate()
			left = epochSymbols
		}
	}
	d.left = left
	return j, nil
}
