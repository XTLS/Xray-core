package tunnel

import (
	"slices"
	"sort"
	"time"

	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

const (
	// maxAhead is how far a packet number may be ahead of the peer's mark.
	maxAhead = 1 << 18
	// maxStripesIn limits the number of incomplete stripes.
	maxStripesIn = 1 << 12

	// lateSpan is after how many packets a measurement of lateness expires.
	lateSpan = 1024
	maxLate  = 250 * time.Millisecond
)

// inbox tracks which numbered packets have arrived, and keeps what is needed to rebuild lost ones.
type inbox struct {
	base    uint64      // the peer's mark: packets below are not needed any more
	slots   []slot      // the packets from base on
	stripes []*inStripe // incomplete stripes, in the order of their first packets
	size    int         // bytes kept

	highest uint64 // highest packet number received
	settled uint64 // below this number packets are not waited for any more
	next    uint64 // below this number all packets have arrived

	// Paths reorder packets. A missing packet counts as lost only after waiting as long as others have been
	// late recently.
	peaks                  []peak // packets that had the highest number when they arrived
	settledPeaks           int    // index of the first one that is not below settled
	lateness, lastLateness time.Duration
	counted                int
}

type slot struct {
	has    bool
	index  uint8
	stripe *inStripe
	body   []byte
}

type peak struct {
	number uint64
	at     time.Time
}

// inStripe is a stripe as seen by its receiver.
type inStripe struct {
	first   uint64
	last    uint64 // highest number of its packets that have arrived
	swift   bool
	path    uint8 // on which its packets arrive
	packets int
	done    bool // all packets have arrived or were rebuilt

	// Known once a repair has arrived.
	count   int
	span    uint64
	whole   bool // repairs are of whole packets, not of halves
	repairs []encoding.Repair
}

func newInbox() inbox { return inbox{base: 1, settled: 1, next: 1} }

func (in *inbox) slot(number uint64) *slot {
	if number < in.base || number-in.base >= uint64(len(in.slots)) {
		return nil
	}
	return &in.slots[number-in.base]
}

// has reports whether a packet has arrived or is not needed any more.
func (in *inbox) has(number uint64) bool {
	s := in.slot(number)
	return number < in.base || s != nil && s.has
}

// put records a packet. It returns false if the number is too far ahead.
func (in *inbox) put(number uint64, s slot) bool {
	if number < in.base {
		return true
	}
	at := number - in.base
	if at >= maxAhead {
		return false
	}
	if n := int(at) + 1 - len(in.slots); n > 0 {
		in.slots = append(in.slots, make([]slot, n)...)
	}
	s.has = true
	in.slots[at] = s
	in.size += len(s.body)
	in.advanceNext()
	return true
}

// advanceNext moves next past the packets that have arrived.
func (in *inbox) advanceNext() {
	for in.next <= in.highest && in.has(in.next) {
		in.next++
	}
}

// dropBefore forgets everything below the peer's mark.
func (in *inbox) dropBefore(mark uint64) {
	if mark <= in.base {
		return
	}
	n := min(mark-in.base, uint64(len(in.slots)))
	for i := range in.slots[:n] {
		in.size -= len(in.slots[i].body)
		bytespool.Free(in.slots[i].body)
		in.slots[i] = slot{}
	}
	in.slots = in.slots[n:]
	in.base, in.next = mark, max(in.next, mark)
	in.advanceNext()
	i := 0
	for i < len(in.stripes) && in.stripes[i].first < mark {
		in.dropRepairs(in.stripes[i])
		i++
	}
	in.stripes = slices.Delete(in.stripes, 0, i)
}

// noteArrival records when a packet arrived. It reports whether that changes what the peer has to know about
// losses.
func (in *inbox) noteArrival(number uint64, now time.Time) (news bool) {
	if in.counted++; in.counted == lateSpan {
		in.lateness, in.lastLateness, in.counted = 0, in.lateness, 0
	}
	if number > in.highest {
		in.highest = number
		in.peaks = append(in.peaks, peak{number, now})
		in.advanceNext()
		return in.settle(now)
	}
	i := sort.Search(len(in.peaks), func(i int) bool { return in.peaks[i].number > number })
	if i < len(in.peaks) {
		in.lateness = min(max(in.lateness, now.Sub(in.peaks[i].at)), maxLate)
	}
	return number < in.settled // the peer believes it to be lost
}

func (in *inbox) wait() time.Duration { return max(in.lateness, in.lastLateness) }

// settle stops waiting for packets that were overtaken long enough ago. It reports whether any of them are
// missing.
func (in *inbox) settle(now time.Time) (news bool) {
	wait := in.wait()
	for in.settledPeaks < len(in.peaks) && now.Sub(in.peaks[in.settledPeaks].at) >= wait {
		to := in.peaks[in.settledPeaks].number + 1
		for ; in.settled < to; in.settled++ {
			news = news || !in.has(in.settled)
		}
		in.settledPeaks++
	}
	if in.settledPeaks > lateSpan {
		in.peaks = slices.Delete(in.peaks, 0, in.settledPeaks-lateSpan/2)
		in.settledPeaks = lateSpan / 2
	}
	return news
}

// settleAt returns when settle has to be called next, or zero.
func (in *inbox) settleAt() time.Time {
	if in.settledPeaks == len(in.peaks) || in.next > in.highest {
		return time.Time{}
	}
	return in.peaks[in.settledPeaks].at.Add(in.wait())
}

// stripe returns the stripe that starts with a packet, and creates it if necessary. It returns nil if there
// are too many.
func (in *inbox) stripe(first uint64, swift bool) *inStripe {
	i := sort.Search(len(in.stripes), func(i int) bool { return in.stripes[i].first >= first })
	if i < len(in.stripes) && in.stripes[i].first == first {
		return in.stripes[i]
	}
	if len(in.stripes) >= maxStripesIn {
		return nil
	}
	s := &inStripe{first: first, last: first, swift: swift}
	in.stripes = slices.Insert(in.stripes, i, s)
	return s
}

// addRepair adds a repair and returns its stripe, or nil if the repair is of no use.
func (in *inbox) addRepair(f *encoding.MuxFrame) *inStripe {
	if f.First < in.base || f.Count < 1 || f.Count > encoding.MaxStripe || f.Span >= encoding.MaxSpan ||
		uint64(f.Count) > f.Span+1 || len(f.Data) <= encoding.RepairOverhead || f.First+f.Span-in.base >= maxAhead {
		return nil
	}
	if f.First+f.Span < in.next {
		return nil // nothing is missing
	}
	s := in.stripe(f.First, f.Swift)
	if s == nil || s.done {
		return nil
	}
	if s.count > 0 && s.whole && !f.Whole {
		in.dropRepairs(s) // the sender has switched to halves, because repairs of whole packets do not fit the path MTU any more
		s.count = 0
	}
	if s.count == 0 {
		s.count, s.span, s.whole = f.Count, f.Span, f.Whole
	}
	if s.count != f.Count || s.span != f.Span || s.whole != f.Whole ||
		len(s.repairs) > 0 && len(s.repairs[0].Data) != len(f.Data) || len(s.repairs) >= 2*s.count+8 ||
		slices.ContainsFunc(s.repairs, func(r encoding.Repair) bool { return r.Seed == f.Seed }) {
		return nil
	}
	s.repairs = append(s.repairs, encoding.Repair{Seed: f.Seed, Data: slices.Clone(f.Data)})
	in.size += len(f.Data)
	return s
}

func (in *inbox) dropRepairs(s *inStripe) {
	for _, r := range s.repairs {
		in.size -= len(r.Data)
	}
	s.repairs = nil
}

// rebuild returns the missing packets of a stripe if they can be recovered. The stripe is complete then, and
// is released.
func (in *inbox) rebuild(s *inStripe) (rebuilt [][]byte) {
	short := s.count - s.packets
	if !s.whole {
		short *= 2
	}
	if s.done || s.count == 0 || short > len(s.repairs) {
		return nil
	}
	packets := make([][]byte, s.count)
	for n := s.first; n <= s.first+s.span; n++ {
		if sl := in.slot(n); sl != nil && sl.stripe == s && int(sl.index) < s.count {
			packets[sl.index] = sl.body
		}
	}
	var missing []int
	for i, p := range packets {
		if p == nil {
			missing = append(missing, i)
		}
	}
	sources := packets
	if !s.whole {
		sources = encoding.Halves(packets)
	}
	if !encoding.Rebuild(sources, s.repairs, encoding.StripeCoefficients) {
		return nil
	}
	for _, i := range missing {
		if s.whole {
			rebuilt = append(rebuilt, packets[i])
		} else {
			rebuilt = append(rebuilt, slices.Concat(sources[2*i], sources[2*i+1]))
		}
	}
	s.done = true
	in.release(s)
	return rebuilt
}

// release frees the packets and repairs kept for a stripe.
func (in *inbox) release(s *inStripe) {
	in.dropRepairs(s)
	for n := s.first; n <= s.last; n++ {
		if sl := in.slot(n); sl != nil && sl.stripe == s {
			in.size -= len(sl.body)
			bytespool.Free(sl.body)
			sl.stripe, sl.body = nil, nil
		}
	}
}

// retire forgets stripes that are complete without repairs. The receiver does not know the size of such a
// stripe. But stripes of one kind follow each other on a path: if a later one has started and nothing before
// it is missing, the earlier one is complete.
func (in *inbox) retire() {
	var begun [2]uint32 // for each kind, a bitmap of paths
	keep := len(in.stripes)
	for i := keep - 1; i >= 0; i-- {
		s := in.stripes[i]
		if s.first <= in.next && s.packets > 0 {
			kind := 0
			if s.swift {
				kind = 1
			}
			if begun[kind]>>s.path&1 != 0 {
				in.release(s)
				continue
			}
			begun[kind] |= 1 << s.path
		}
		keep--
		in.stripes[keep] = s
	}
	in.stripes = slices.Delete(in.stripes, 0, keep)
}

// tally fills in a tally. It lists every stripe that anything has arrived of, except for retired ones, because
// the sender assumes that nothing has arrived of those that are not listed.
func (in *inbox) tally(t *encoding.Tally) {
	in.retire()
	*t = encoding.Tally{Highest: in.highest, Settled: in.settled, Next: in.next, Stripes: t.Stripes[:0]}
	for _, s := range in.stripes {
		t.Stripes = append(t.Stripes, encoding.StripeState{First: s.first, Whole: s.done, Packets: s.packets, Repairs: len(s.repairs)})
	}
}
