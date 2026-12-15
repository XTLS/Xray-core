package strmatcher

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"math"
	"runtime"
	"slices"
	"unsafe"

	"github.com/xtls/xray-core/common/mmap"
)

// Flags of a level1 slot, stored above the record offset.
const (
	mphDomain  = 1 << 31 // matches the pattern and its subdomains
	mphFull    = 1 << 30 // matches the pattern only
	mphParent  = 1 << 29 // matches subdomains only, from a pattern with a leading dot
	mphOffMask = mphParent - 1
)

// mphKinds are the slot flags in the order Match reports their values.
var mphKinds = [...]uint32{mphFull, mphParent, mphDomain}

// mphMultipliers are odd multipliers for the suffix hash. Build moves to the next one if two patterns collide.
var mphMultipliers = [...]uint64{0x9e3779b97f4a7c15, 0xc2b2ae3d27d4eb4f, 0x165667b19e3779f9, 0x27d4eb2f165667c5}

var (
	errMphCollision = errors.New("strmatcher: suffix hash collision in MphMatcherGroup")
	errMphBuilt     = errors.New("strmatcher: MphMatcherGroup is already built")
)

// MphMatcherGroup is an implementation of MatcherGroup for Full and Domain matchers.
// Each distinct pattern is stored once as a record in arena: its length (255 means a uvarint length follows),
// its bytes and, if the group holds more than one distinct value, its values. A minimal perfect hash table
// built with hash, displace and compress (http://cmph.sourceforge.net/papers/esa09.pdf) maps a pattern to its
// record. Patterns are hashed from the right, so one pass over the input hashes all its parent domains.
type MphMatcherGroup struct {
	// might be in mmap
	arena  string   // encoded patterns and optional value lists
	level0 []uint16 // bucket -> seed
	level1 []uint32 // slot -> flags | record offset
	fp     []uint8  // slot -> low byte of its pattern's hash, rejects most misses without reading arena

	n0, n1 uint32
	mul    uint64 // multiplier of the suffix hash
	single uint32 // the only value if !multi
	multi  bool

	mapping *mmap.Mapping // keeps the read-only tables and arena alive

	buf    []byte   // length-prefixed patterns in Add order
	recs   []uint32 // flags | offset into buf
	values []uint32 // only populated for multiple distinct values
}

func NewMphMatcherGroup() *MphMatcherGroup {
	return new(MphMatcherGroup)
}

// AddFullMatcher implements MatcherGroupForFull.
func (g *MphMatcherGroup) AddFullMatcher(matcher FullMatcher, value uint32) {
	g.add([]byte(matcher.Pattern()), mphFull, value)
}

// AddDomainMatcher implements MatcherGroupForDomain.
func (g *MphMatcherGroup) AddDomainMatcher(matcher DomainMatcher, value uint32) {
	g.add([]byte(matcher.Pattern()), mphDomain, value)
}

func (g *MphMatcherGroup) add(pattern []byte, flag, value uint32) {
	if g.arena != "" {
		panic(errMphBuilt)
	}
	for _, c := range pattern {
		if c >= 0x80 || ('A' <= c && c <= 'Z') {
			pattern = bytes.ToLower(pattern)
			break
		}
	}
	if len(g.recs) == 0 {
		g.single = value
	} else if !g.multi && value != g.single {
		g.multi = true
		g.values = make([]uint32, len(g.recs), cap(g.recs))
		for i := range g.values {
			g.values[i] = g.single
		}
	}
	g.appendPattern(pattern, flag, value)
	if len(pattern) > 0 && pattern[0] == '.' {
		// ".x" also matches subdomains of "x".
		g.appendPattern(pattern[1:], mphParent, value)
	}
}

func (g *MphMatcherGroup) appendPattern(pattern []byte, flag, value uint32) {
	g.recs = append(g.recs, flag|uint32(len(g.buf)))
	if g.multi {
		g.values = append(g.values, value)
	}
	if len(pattern) < 255 {
		g.buf = append(g.buf, byte(len(pattern)))
	} else {
		g.buf = binary.AppendUvarint(append(g.buf, 255), uint64(len(pattern)))
	}
	g.buf = append(g.buf, pattern...)
}

// Build builds the hash table. It must be called once, after the last Add.
func (g *MphMatcherGroup) Build() error {
	if g.arena != "" {
		return errMphBuilt
	}
	// Keep a byte past the last pattern and a valid length byte even for an empty group.
	g.buf = append(g.buf, 0, 0)
	if len(g.buf) > mphOffMask {
		return errors.New("too many rules for MphMatcherGroup")
	}
	recs := g.recs
	g.recs = nil
	g.arena = freezeArena(g.buf, !g.multi)
	g.buf = nil
	for _, mul := range mphMultipliers {
		g.mul = mul
		var start []uint32
		recs, start = g.groupRecords(recs)
		if len(g.arena) > mphOffMask {
			return errors.New("too many rules for MphMatcherGroup")
		}
		if err := g.place(recs, start); err == errMphCollision {
			continue
		} else if err != nil {
			return err
		}
		g.mapTables()
		return nil
	}
	return errMphCollision
}

// Store wider elements first so each table is naturally aligned without padding.
func (g *MphMatcherGroup) mapTables() {
	level1, level0, fp := tableBytes(g.level1), tableBytes(g.level0), tableBytes(g.fp)
	if len(level1)+len(level0)+len(fp)+len(g.arena) < 4<<10 {
		return
	}
	m, err := mmap.From(level1, level0, fp, g.arena)
	if err != nil {
		return // Keep the original heap-backed matcher.
	}
	g.mapping = m
	data := m.View()
	g.level1 = unsafe.Slice((*uint32)(unsafe.Pointer(unsafe.StringData(data))), len(g.level1))
	data = data[len(level1):]
	g.level0 = unsafe.Slice((*uint16)(unsafe.Pointer(unsafe.StringData(data))), len(g.level0))
	data = data[len(level0):]
	g.fp = unsafe.Slice(unsafe.StringData(data), len(fp))
	g.arena = data[len(fp):]
}

func tableBytes[T uint32 | uint16 | uint8](table []T) string {
	return unsafe.String((*byte)(unsafe.Pointer(unsafe.SliceData(table))), len(table)*int(unsafe.Sizeof(table[0])))
}

// The backing array is never modified after it becomes an arena.
func freezeArena(buf []byte, trim bool) string {
	if trim && cap(buf)-len(buf) > len(buf)/32 {
		buf = slices.Clone(buf)
	}
	return unsafe.String(unsafe.SliceData(buf), len(buf))
}

// Only a multi-value group needs to rewrite the records with lists of rule indices.
func (g *MphMatcherGroup) writeRecords(recs, start []uint32) []uint32 {
	// Budget one count and one value per record. Merging only reduces this bound.
	size := len(g.arena) + 2*len(recs)
	for _, v := range g.values {
		for ; v >= 128; v >>= 7 {
			size++
		}
	}
	arena := make([]byte, 0, size)
	out := g.level1[:0]
	var vals [len(mphKinds)][]uint32
	for b := range g.n0 {
		order := g.level1[start[b]:start[b+1]]
		start[b] = uint32(len(out))
		// Keep equal keys in Add order to preserve rule priority.
		slices.SortFunc(order, func(a, b uint32) int {
			return cmp.Or(cmp.Compare(g.recKey(recs[a]), g.recKey(recs[b])), cmp.Compare(a, b))
		})
		for i := 0; i < len(order); {
			off := recs[order[i]] & mphOffMask
			p, n := g.recSpan(off)
			key := g.arena[p : p+n]
			for ; i < len(order) && g.recKey(recs[order[i]]) == key; i++ {
				j := order[i]
				// Each input record has exactly one kind before merging.
				t := slices.Index(mphKinds[:], recs[j]&^mphOffMask)
				if !slices.Contains(vals[t], g.values[j]) {
					vals[t] = append(vals[t], g.values[j])
				}
			}
			rec := uint32(len(arena))
			arena = append(arena, g.arena[off:p+n]...)
			for t, v := range vals {
				if len(v) == 0 {
					continue
				}
				rec |= mphKinds[t]
				arena = binary.AppendUvarint(arena, uint64(len(v)))
				for _, x := range v {
					arena = binary.AppendUvarint(arena, uint64(x))
				}
				vals[t] = v[:0]
			}
			out = append(out, rec)
		}
	}
	start[g.n0] = uint32(len(out))
	g.values = nil
	g.arena = freezeArena(append(arena, 0), true)
	copy(recs, out)
	return recs[:len(out)]
}

func (g *MphMatcherGroup) hash(rec uint32) uint64 {
	return mphMix(mphHash(g.mul, g.recKey(rec)))
}

// groupRecords uses the empty slot and fingerprint tables for a counting sort.
// Equal keys share a bucket, so single-value groups need no global key sort.
func (g *MphMatcherGroup) groupRecords(recs []uint32) ([]uint32, []uint32) {
	r := len(recs)
	n0, n1 := max(1, r/3), max(1, r+r/99)
	g.n0, g.n1 = uint32(n0), uint32(n1)
	g.level1 = make([]uint32, n1)
	g.fp = make([]byte, n1)
	var start []uint32
	if cap(recs)-r >= n0+1 {
		start = recs[r : r+n0+1]
		clear(start)
	} else {
		start = make([]uint32, n0+1)
	}
	for _, rec := range recs {
		start[g.bucket(g.hash(rec))]++
	}
	for b := 1; b <= n0; b++ {
		start[b] += start[b-1]
	}
	for i, rec := range recs {
		h := g.hash(rec)
		b := g.bucket(h)
		start[b]--
		if g.values != nil {
			rec = uint32(i)
		}
		g.level1[start[b]] = rec
		g.fp[start[b]] = byte(h)
	}

	switch {
	case g.values != nil:
		recs = g.writeRecords(recs, start)
	case g.multi:
		copy(recs, g.level1) // Already merged on the first pass.
	default:
		recs = g.mergeRecords(recs, start)
	}
	// After merging many duplicate keys, resize the tables once for the unique set.
	if r-len(recs) > r/32 && len(g.arena) <= mphOffMask {
		return g.groupRecords(recs)
	}
	clear(g.level1)
	clear(g.fp)
	return recs, start
}

// mergeRecords combines flags of equal keys in each single-value bucket.
func (g *MphMatcherGroup) mergeRecords(recs, start []uint32) []uint32 {
	out := recs[:0]
	waste := 0
	for b := range g.n0 {
		lo, hi := start[b], start[b+1]
		start[b] = uint32(len(out))
	next:
		for i := lo; i < hi; i++ {
			rec := g.level1[i]
			for j := start[b]; j < uint32(len(out)); j++ {
				if g.fp[i] == g.fp[j] && g.recKey(rec) == g.recKey(out[j]) {
					out[j] |= rec &^ mphOffMask
					p, n := g.recSpan(rec & mphOffMask)
					waste += int(p + n - (rec & mphOffMask))
					continue next
				}
			}
			g.fp[len(out)] = g.fp[i]
			out = append(out, rec)
		}
	}
	start[g.n0] = uint32(len(out))
	// Repack only when duplicates would leave a significant amount of unused storage.
	if waste > len(g.arena)/32 {
		arena := make([]byte, 0, len(g.arena)-waste)
		for i, rec := range out {
			off := rec & mphOffMask
			p, n := g.recSpan(off)
			out[i] = rec&^mphOffMask | uint32(len(arena))
			arena = append(arena, g.arena[off:p+n]...)
		}
		g.arena = freezeArena(append(arena, 0), false)
	}
	return out
}

// place visits the largest buckets first. Only the current bucket needs full hashes.
func (g *MphMatcherGroup) place(recs, start []uint32) error {
	g.level0 = make([]uint16, g.n0)
	occupied := make([]uint64, (g.n1+63)/64)
	var hashes []uint64
	var slots []uint32
	// Bucket sizes are small. Scan the compact offsets once per distinct size
	// instead of allocating and sorting another array of bucket indices.
	for size := uint32(math.MaxUint32); size > 0; {
		var smaller uint32
	next:
		for b := range g.n0 {
			n := start[b+1] - start[b]
			if n < size {
				smaller = max(smaller, n)
			}
			if n != size {
				continue
			}
			m := recs[start[b]:start[b+1]]
			hashes = hashes[:0]
			for _, rec := range m {
				h := g.hash(rec)
				if slices.Contains(hashes, h) {
					return errMphCollision
				}
				hashes = append(hashes, h)
			}
		search:
			for seed := range math.MaxUint16 + 1 {
				slots = slots[:0]
				for _, h := range hashes {
					s := g.slot(h, uint16(seed))
					if occupied[s/64]&(1<<(s%64)) != 0 || slices.Contains(slots, s) {
						continue search
					}
					slots = append(slots, s)
				}
				for k, rec := range m {
					s := slots[k]
					occupied[s/64] |= 1 << (s % 64)
					g.level1[s] = rec
					g.fp[s] = uint8(hashes[k])
				}
				g.level0[b] = uint16(seed)
				continue next
			}
			return errors.New("strmatcher: no seed found for a bucket in MphMatcherGroup")
		}
		size = smaller
	}
	return nil
}

// mphHash is the suffix hash of s, taken from the right: the hash of s[i:] is the state after reading s[i].
func mphHash(mul uint64, s string) uint64 {
	h := uint64(0)
	for i := len(s) - 1; i >= 0; i-- {
		h = h*mul + uint64(s[i])
	}
	return h
}

// mphMix spreads the weak low bits of a suffix hash.
func mphMix(h uint64) uint64 {
	h ^= h >> 32
	h *= 0xd6e8feb86659fd93
	return h ^ h>>32
}

func (g *MphMatcherGroup) bucket(f uint64) uint32 {
	return uint32(((f >> 32) * uint64(g.n0)) >> 32)
}

func (g *MphMatcherGroup) slot(f uint64, seed uint16) uint32 {
	x := ((f ^ uint64(seed)*0x9e3779b97f4a7c15) * 0xc4ceb9fe1a85ec53) >> 32
	return uint32((x * uint64(g.n1)) >> 32)
}

func (g *MphMatcherGroup) uvarint(p uint32) (x, next uint32) {
	for shift := 0; ; shift += 7 {
		c := g.arena[p]
		p++
		x |= uint32(c&0x7f) << shift
		if c < 0x80 {
			return x, p
		}
	}
}

// recSpan returns where the pattern of the record at off starts and how long it is.
func (g *MphMatcherGroup) recSpan(off uint32) (p, n uint32) {
	n, p = uint32(g.arena[off]), off+1
	if n == 255 {
		n, p = g.uvarint(p)
	}
	return p, n
}

func (g *MphMatcherGroup) recKey(rec uint32) string {
	p, n := g.recSpan(rec & mphOffMask)
	return g.arena[p : p+n]
}

// lookup returns the level1 entry of s, or 0 if s is not a pattern. h is the suffix hash of s.
func (g *MphMatcherGroup) lookup(h uint64, s string) uint32 {
	f := mphMix(h)
	// bucket < n0 == len(level0) and slot < n1 == len(level1) == len(fp), skip the bounds checks
	seed := *(*uint16)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(g.level0)), uintptr(g.bucket(f))*2))
	slot := uintptr(g.slot(f, seed))
	if *(*uint8)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(g.fp)), slot)) != uint8(f) {
		return 0
	}
	e := *(*uint32)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(g.level1)), slot*4))
	if len(s) < 255 {
		// A record whose length byte is len(s) has len(s) pattern bytes after it
		p := unsafe.Add(unsafe.Pointer(unsafe.StringData(g.arena)), e&mphOffMask)
		if int(*(*byte)(p)) == len(s) && unsafe.String((*byte)(unsafe.Add(p, 1)), len(s)) == s {
			return e
		}
		return 0
	}
	if g.recKey(e) == s {
		return e
	}
	return 0
}

// appendValues appends the values of record e for the flags in want, in mphKinds order.
func (g *MphMatcherGroup) appendValues(dst []uint32, e, want uint32) []uint32 {
	if !g.multi {
		for _, flag := range mphKinds {
			if e&want&flag != 0 {
				dst = append(dst, g.single)
			}
		}
		return dst
	}
	if e&want == 0 {
		return dst
	}
	p, n := g.recSpan(e & mphOffMask)
	p += n
	for _, flag := range mphKinds {
		if e&flag == 0 {
			continue
		}
		var count, v uint32
		for count, p = g.uvarint(p); count > 0; count-- {
			v, p = g.uvarint(p)
			if want&flag != 0 {
				dst = append(dst, v)
			}
		}
	}
	return dst
}

// Match implements MatcherGroup.Match. Values of an exact match come first (Full, then Domain), then those of
// the parent domains, nearest first.
func (g *MphMatcherGroup) Match(input string) []uint32 {
	var stack [8]uint32
	parents := stack[:0] // TLD side first
	h, mul := uint64(0), g.mul
	for i := len(input) - 1; i >= 0; i-- {
		if input[i] == '.' {
			if e := g.lookup(h, input[i+1:]); e&(mphDomain|mphParent) != 0 {
				parents = append(parents, e)
			}
		}
		h = h*mul + uint64(input[i])
	}
	exact := g.lookup(h, input)
	if exact&(mphFull|mphDomain) == 0 && len(parents) == 0 {
		runtime.KeepAlive(g)
		return nil
	}
	result := g.appendValues(make([]uint32, 0, len(parents)+1), exact, mphFull|mphDomain)
	for k := len(parents) - 1; k >= 0; k-- {
		result = g.appendValues(result, parents[k], mphParent|mphDomain)
	}
	runtime.KeepAlive(g)
	return result
}

// MatchAny implements MatcherGroup.MatchAny.
func (g *MphMatcherGroup) MatchAny(input string) bool {
	h, mul := uint64(0), g.mul
	for i := len(input) - 1; i >= 0; i-- {
		if input[i] == '.' && g.lookup(h, input[i+1:])&(mphDomain|mphParent) != 0 {
			runtime.KeepAlive(g)
			return true
		}
		h = h*mul + uint64(input[i])
	}
	matched := g.lookup(h, input)&(mphFull|mphDomain) != 0
	runtime.KeepAlive(g)
	return matched
}
