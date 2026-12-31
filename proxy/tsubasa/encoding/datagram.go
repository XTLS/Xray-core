package encoding

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/klauspost/reedsolomon"
)

// Stream datagrams can be sent outside the packets of the stream layer. With CapDirect a datagram is a DATA
// frame, or several FRAG frames if it is too large (sections 5.1 and 5.13). If both ends also have CapGuard,
// each of these frames is inside a SOURCE frame, which numbers it. REPAIR frames are sent in between, which
// are linear combinations of recent SOURCEs (section 5.12). With NACK frames an end requests more repairs if
// those are not sufficient.

const (
	dataHeader         = 1 + 2 + 4
	dataShortHeader    = 1 + 3
	fragHeader         = 1 + 2 + 4 + 2 + 2 + 2
	windowRepairHeader = 1 + 2 + 2

	// GuardOverhead is the maximum overhead of a frame in a SOURCE or a REPAIR.
	GuardOverhead = windowRepairHeader + lengthSize

	streamDatagram = 0x01 // first byte of a DATA payload that is a stream datagram
)

// Fragment describes the payload of a FRAG frame.
type Fragment struct {
	Message uint16 // identifies the datagram
	Offset  int
	Total   int
}

// Request asks for repairs of the last Reach SOURCEs up to Last, which are the low bits of its number. Missing
// is how many of these have been lost.
type Request struct {
	ID      uint16
	Last    uint16
	Reach   int
	Missing int
}

// LastOf returns the full number of Last, given the highest number used so far.
func (r *Request) LastOf(highest uint64) uint64 { return nearest(highest, uint64(r.Last), 16) }

// DataOverhead is the size of the header of a DATA frame, and FragOverhead that of a FRAG frame.
func DataOverhead(short bool) int {
	if short {
		return dataShortHeader
	}
	return dataHeader
}

const FragOverhead = fragHeader

// AppendData appends a DATA frame. In the short form the data has to be the end of the packet.
func AppendData(b []byte, sequence uint32, data []byte, short bool) []byte {
	if short {
		b = append(b, FrameDataShort, byte(sequence>>16), byte(sequence>>8), byte(sequence))
	} else {
		b = binary.BigEndian.AppendUint16(append(b, FrameData), uint16(len(data)))
		b = binary.BigEndian.AppendUint32(b, sequence)
	}
	return append(b, data...)
}

// AppendFrag appends a FRAG frame.
func AppendFrag(b []byte, sequence uint32, p Fragment, data []byte) []byte {
	b = binary.BigEndian.AppendUint16(append(b, FrameFrag), p.Message)
	b = binary.BigEndian.AppendUint32(b, sequence)
	b = binary.BigEndian.AppendUint16(b, uint16(p.Offset))
	b = binary.BigEndian.AppendUint16(b, uint16(p.Total))
	return append(binary.BigEndian.AppendUint16(b, uint16(len(data))), data...)
}

// AppendSource appends the header of a SOURCE frame. It has to be followed by another frame.
func AppendSource(b []byte, number uint64) []byte {
	return append(b, FrameSource, byte(number>>16), byte(number>>8), byte(number))
}

// AppendRequests appends a NACK frame.
func AppendRequests(b []byte, requests []Request) []byte {
	b = append(b, FrameNack, byte(len(requests)))
	for _, r := range requests {
		b = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, r.ID), r.Last)
		b = append(binary.BigEndian.AppendUint16(b, uint16(r.Reach)), byte(min(r.Missing, 0xff)))
	}
	return b
}

// parseDatagram parses the frames described above.
func (f *Frame) parseDatagram(b []byte) error {
	r := reader{b: b[1:]}
	switch f.Type {
	case FrameData:
		size := r.uint(2)
		r.uint(4)
		f.Data = r.bytes(size)
	case FrameDataShort:
		r.uint(3)
		f.Data = r.b
	case FrameFrag:
		f.Fragment.Message = uint16(r.uint(2))
		r.uint(4)
		f.Fragment.Offset, f.Fragment.Total = int(r.uint(2)), int(r.uint(2))
		f.Data = r.bytes(r.uint(2))
	case FrameSource:
		f.Number, f.Data = uint32(r.uint(3)), r.b
	case FrameRepair:
		f.Number, f.How, f.Data = uint32(r.uint(2)), uint16(r.uint(2)), r.b
	case FrameNack:
		for n := r.uint(1); n > 0 && !r.bad; n-- {
			f.Requests = append(f.Requests, Request{ID: uint16(r.uint(2)), Last: uint16(r.uint(2)), Reach: int(r.uint(2)), Missing: int(r.uint(1))})
		}
	}
	if r.bad {
		return ErrShort
	}
	return nil
}

// AppendStreamDatagram appends the payload for a stream datagram.
func AppendStreamDatagram(b []byte, token uint32, stream uint64, datagram []byte) []byte {
	b = binary.BigEndian.AppendUint32(append(b, streamDatagram), token)
	return append(binary.AppendUvarint(b, stream), datagram...)
}

// ParseStreamDatagram parses the payload of a stream datagram. It returns false for other payloads, which are
// IP packets.
func ParseStreamDatagram(b []byte) (token uint32, stream uint64, datagram []byte, ok bool) {
	if len(b) < 5 || b[0] != streamDatagram {
		return 0, 0, nil, false
	}
	stream, n := binary.Uvarint(b[5:])
	if n <= 0 {
		return 0, 0, nil, false
	}
	return binary.BigEndian.Uint32(b[1:]), stream, b[5+n:], true
}

// Reassembler reassembles datagrams from FRAG frames.
type Reassembler struct {
	parts []*partial // the oldest first
}

type partial struct {
	message uint16
	data    []byte
	have    int
	offsets []int
}

// maxParted limits the number of incomplete datagrams.
const maxParted = 64

// Add handles a FRAG frame. It returns the payload once it is complete.
func (p *Reassembler) Add(f *Frame) []byte {
	i := slices.IndexFunc(p.parts, func(m *partial) bool { return m.message == f.Fragment.Message && len(m.data) == f.Fragment.Total })
	if i < 0 {
		if len(p.parts) >= maxParted {
			p.parts = slices.Delete(p.parts, 0, 1)
		}
		i = len(p.parts)
		p.parts = append(p.parts, &partial{message: f.Fragment.Message, data: make([]byte, f.Fragment.Total)})
	}
	m := p.parts[i]
	if f.Fragment.Offset+len(f.Data) > len(m.data) || slices.Contains(m.offsets, f.Fragment.Offset) {
		return nil
	}
	m.have += copy(m.data[f.Fragment.Offset:], f.Data)
	if m.offsets = append(m.offsets, f.Fragment.Offset); m.have < len(m.data) {
		return nil
	}
	p.parts = slices.Delete(p.parts, i, i+1)
	return m.data
}

// A REPAIR frame encodes in two bytes what it covers. Six bits are its reach, the number of SOURCEs it goes
// back. It covers all of the last nearSources SOURCEs, and one out of every 2^t before these, where t has
// three bits. The remaining bits distinguish repairs that cover the same.
const (
	nearSources = 32
	repairIndex = 0x7f

	// MaxReach is the maximum reach of a REPAIR.
	MaxReach = 15 << 6
)

func reachOf(v int) int {
	if v < 16 {
		return v
	}
	return (8 + v&7) << (v>>3 - 1)
}

// Reach returns the smallest possible reach that is at least n, or the largest one up to most if that is
// exceeded.
func Reach(n, most int) (reach int) {
	for v := 1; v < 64 && reach < n && reachOf(v) <= most; v++ {
		reach = reachOf(v)
	}
	return reach
}

// repairSources returns which SOURCEs a REPAIR covers, as distances from the last one, and their coefficients.
func repairSources(last, how uint16) (coefficients []byte, distances []int) {
	reach, turn := reachOf(int(how>>10)), int(how>>7&7)
	near := min(reach, nearSources)
	turns := (reach - near) >> turn
	b := make([]byte, near+2*turns)
	StripeCoefficients(b, RepairSeed(uint32(last), uint32(how)))
	distances = make([]int, near+turns)
	for i := range distances {
		if distances[i] = i; i >= near {
			distances[i] = near + (i-near)<<turn + int(b[i+turns]>>(8-turn))
		}
	}
	return b[:near+turns], distances
}

// AppendWindowRepair appends a REPAIR frame for the frames in the SOURCEs up to number last, which comes first
// in sources. Their number must be a possible reach. Repairs of the same sources need different indexes.
func AppendWindowRepair(b []byte, last uint64, index int, sources [][]byte) []byte {
	v := 0
	for reachOf(v) < len(sources) {
		v++
	}
	how := uint16(v<<10 | index&repairIndex)
	b = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(append(b, FrameRepair), uint16(last)), how)
	return AppendRepair(b, sources, RepairSeed(uint32(uint16(last)), uint32(how)), StripeCoefficients)
}

const (
	// windowSources is the size of a Window, which is a little more than MaxReach.
	windowSources = 1024
	maxEquations  = 256
)

// Window keeps the latest SOURCEs of the peer, and rebuilds missing ones as soon as the received REPAIRs
// permit.
type Window struct {
	first, next uint64 // the window begins at first, and next follows the highest known number
	sources     [windowSources]source
	equations   []*equation
}

type source struct {
	has  bool
	data []byte
}

// equation is a REPAIR from which the known SOURCEs have been subtracted: sum is the sum of the missing ones,
// each multiplied by its coefficient. The equations are kept in reduced form: the source at pivot has the
// coefficient 1, and appears in no other equation.
type equation struct {
	coefficients [windowSources]byte // indexed by the number of the SOURCE modulo windowSources
	sum          []byte
	pivot        int
}

func (w *Window) at(number uint64) *source { return &w.sources[number%windowSources] }

// Next returns the number after the highest one that the peer is known to have used.
func (w *Window) Next() uint64 { return w.next }

// Has reports whether a SOURCE has been received or rebuilt, or is not needed any more.
func (w *Window) Has(number uint64) bool {
	return number < w.first || number < w.next && w.at(number).has
}

// CountMissing returns how many of the last reach SOURCEs up to last are missing.
func (w *Window) CountMissing(last uint64, reach int) (n int) {
	for d := range uint64(reach) {
		if d <= last && !w.Has(last-d) {
			n++
		}
	}
	return n
}

// AddSource handles a SOURCE with the given low 24 bits of its number. It returns the frames that become
// known: this one, and those it helps to rebuild. They are valid until the next call.
func (w *Window) AddSource(low uint32, frame []byte) (known [][]byte) {
	number := w.advance(uint64(low), 24)
	if w.Has(number) {
		return nil
	}
	s := w.at(number)
	s.has, s.data = true, append(s.data[:0], frame...)
	place := int(number % windowSources)
	var pivots []*equation
	w.equations = slices.DeleteFunc(w.equations, func(e *equation) bool {
		if c := e.coefficients[place]; c != 0 {
			e.coefficients[place] = 0
			e.add(s.data, c)
			if e.pivot == place {
				pivots = append(pivots, e)
				return true
			}
		}
		return false
	})
	for _, e := range pivots {
		w.addEquation(e) // it needs another pivot
	}
	return append([][]byte{frame}, w.solve()...)
}

// AddRepair handles a REPAIR, and returns the frames that are rebuilt with it.
func (w *Window) AddRepair(low uint32, how uint16, coded []byte) (known [][]byte) {
	last := w.advance(uint64(low), 16)
	coefficients, distances := repairSources(uint16(low), how)
	e := &equation{sum: slices.Clone(coded)}
	missing := false
	for i, d := range distances {
		if uint64(d) > last || last-uint64(d) < w.first {
			return nil
		}
		number := last - uint64(d)
		if s := w.at(number); s.has {
			e.add(s.data, coefficients[i])
		} else {
			e.coefficients[number%windowSources] = coefficients[i]
			missing = true
		}
	}
	if !missing || len(w.equations) >= maxEquations {
		return nil
	}
	w.addEquation(e)
	return w.solve()
}

// Forget drops all SOURCEs before a number, and stops waiting for the missing ones.
func (w *Window) Forget(before uint64) {
	for before = min(before, w.next); w.first < before; w.first++ {
		w.drop(w.first)
	}
}

func (w *Window) drop(number uint64) {
	*w.at(number) = source{}
	w.equations = slices.DeleteFunc(w.equations, func(e *equation) bool { return e.coefficients[number%windowSources] != 0 })
}

// advance returns the full number for the given low bits, and moves the window forward if necessary.
func (w *Window) advance(low uint64, bits int) (number uint64) {
	number = nearest(max(w.next, 1)-1, low, bits)
	if number < w.next {
		return number
	}
	if number >= w.next+windowSources {
		w.Forget(w.next)
		w.first = number + 1 - windowSources
	} else {
		w.Forget(max(number+1, windowSources) - windowSources)
	}
	w.next = number + 1
	return number
}

// add adds a source, multiplied by c, to the sum.
func (e *equation) add(source []byte, c byte) {
	e.grow(lengthSize + len(source))
	addSource(e.sum, source, c)
}

func (e *equation) grow(size int) {
	if n := size - len(e.sum); n > 0 {
		e.sum = append(e.sum, make([]byte, n)...)
	}
}

// addAll adds another equation, multiplied by c.
func (e *equation) addAll(o *equation, c byte) {
	if c != 0 {
		e.grow(len(o.sum))
		field.GalMulSliceXor(c, o.coefficients[:], e.coefficients[:])
		field.GalMulSliceXor(c, o.sum, e.sum)
	}
}

// addEquation adds an equation, unless it is linearly dependent on the others.
func (w *Window) addEquation(e *equation) {
	for _, o := range w.equations {
		e.addAll(o, e.coefficients[o.pivot])
	}
	e.pivot = slices.IndexFunc(e.coefficients[:], func(c byte) bool { return c != 0 })
	if e.pivot < 0 {
		return
	}
	scale := reedsolomon.Inv(e.coefficients[e.pivot])
	field.GalMulSlice(scale, slices.Clone(e.coefficients[:]), e.coefficients[:])
	field.GalMulSlice(scale, slices.Clone(e.sum), e.sum)
	for _, o := range w.equations {
		o.addAll(e, o.coefficients[e.pivot])
	}
	w.equations = append(w.equations, e)
}

// solve removes the equations with a single unknown source left, and returns these sources.
func (w *Window) solve() (known [][]byte) {
	w.equations = slices.DeleteFunc(w.equations, func(e *equation) bool {
		if bytes.Count(e.coefficients[:], []byte{0}) < windowSources-1 {
			return false
		}
		if len(e.sum) >= lengthSize {
			if size := int(binary.BigEndian.Uint16(e.sum)); lengthSize+size <= len(e.sum) {
				s := &w.sources[e.pivot]
				s.has, s.data = true, e.sum[lengthSize:][:size:size]
				known = append(known, s.data)
			}
		}
		return true
	})
	return known
}
