package encoding

import (
	"encoding/binary"
	"slices"
)

// The stream layer carries streams in the STREAM frames of a session. Because PROTOCOL.md does not specify it,
// its format is described here. A stream layer packet has two parts, one of which can be missing:
//
//	0x00 | size | status frames
//	number | mark | frames
//
// Numbers are varints as in encoding/binary, unless a size in bits is given. Those are big-endian integers.
//
// Status frames mostly acknowledge packets. They are neither numbered nor acknowledged nor repaired, because
// later ones replace them.
//
// The second part has a packet number, starting at 1. mark is the distance from there to the oldest packet that
// the receiver has to keep for rebuilding others.
//
// Lost packets are not retransmitted. Packets are grouped into stripes, and the sender sends repairs, which are
// linear combinations of all packets of a stripe (see repair.go), until the receiver has as many packets and
// repairs as the stripe has packets. The second part of a packet is what counts for this. It includes a MEMBER
// frame, which tells its position in the stripe. There are normal stripes, and swift ones for datagrams and
// other data that must not wait for a bulk transfer. On each path one stripe of each kind can be open.
//
//	0x01 STREAM    flags 8 (1: end of the stream) | stream | offset | size | data
//	0x03 CREDIT    stream, or 0 for the connection | offset
//	0x04 RESET     stream | code 8
//	0x05 OPEN      stream | size 8 | address
//	0x06 PING
//	0x07 REPAIR    first packet of the stripe | span | packets | seed 32 | size | data; of half packets
//	0x09 PACE      sequence number | packets | microseconds: when to send a TALLY
//	0x0a DATAGRAM  stream | size | data
//	0x0b MEMBER    index in the stripe | distance to its first packet
//	0x0d TALLY     status frame, see below
//	0x0e WINDOWS   initial window of each stream | of the connection
//	0x0f GONE      status frame: the connection does not exist any more
//	0x10           MEMBER of a swift stripe
//	0x11           REPAIR of a swift stripe, where packets is doubled, plus 1 for repairs of whole packets
//	0x12 AGAIN     status frame: per mille; not used here
//	0x13 WAYS      status frame: count | count times (path 8 | distance); not used here
//	0x14           REPAIR of whole packets
//	0x15 COPY      status frame: the packet is sent on another path as well
//	0x18 to 0x1b   STREAM and MEMBER in one (1: end of the stream, 2: swift), up to the end of the packet:
//	               stream | offset | data | index 8 | distance 16
//	0x1c to 0x1f   REPAIR (1: of whole packets, 2: swift), up to the end of the packet:
//	               distance to the first packet 24 | span 16 | packets-1 8 | index 16 | data
//
// span is the distance between the first and the last packet of the stripe.
//
// Repairs are made of whole packets, or of half packets if the packets are so large that a repair of whole ones
// would exceed the path MTU. Each packet is two sources then, the first of which has the extra byte.
//
// A TALLY consists of
//
//	the highest packet number received
//	the distance from the number after that to the one below which packets are not waited for any more
//	the distance from the same number to the one below which all packets have arrived
//	the number of stripes that follow, doubled, plus 1 if there are more
//
// and for each stripe
//
//	its first packet, as the distance to the highest number, or to the stripe before
//	0 if it is complete, or else the number of its packets received plus 1, and the number of its repairs
//
// Every stripe of which something has arrived is listed, except for those that are known to be complete. The
// sender assumes that nothing has arrived of a stripe that it does not find in the list.
const (
	muxStatus    = 0x00
	MuxStream    = 0x01
	MuxCredit    = 0x03
	MuxReset     = 0x04
	MuxOpen      = 0x05
	MuxPing      = 0x06
	MuxRepair    = 0x07
	MuxPace      = 0x09
	MuxDatagram  = 0x0a
	MuxMember    = 0x0b
	MuxTally     = 0x0d
	MuxWindows   = 0x0e
	MuxGone      = 0x0f
	swiftMember  = 0x10
	swiftRepair  = 0x11
	MuxAgain     = 0x12
	MuxWays      = 0x13
	wholeRepair  = 0x14
	MuxCopy      = 0x15
	lastStream   = 0x18
	lastRepair   = 0x1c
	flagLast     = 1
	flagWhole    = 1
	flagSwift    = 2
	maxStripes   = 400
	stripeTail   = 1 + 2
	repairHeader = 1 + 3 + 2 + 1 + 2
)

const (
	// MaxStripe is the maximum number of packets in a stripe, and MaxSpan the range of packet numbers it may
	// have.
	MaxStripe = 256
	MaxSpan   = 4 * MaxStripe
)

// Codes of RESET frames.
const (
	ResetFailed  = 1 // the target cannot be reached, or there are too many streams
	ResetCredit  = 2 // flow control was violated
	ResetEnded   = 3 // the connection to the target has failed
	ResetStopped = 4 // nobody reads the stream any more
)

// MuxFrame is a frame of a stream layer packet. Data refers to the packet.
type MuxFrame struct {
	Type byte
	ID   uint64 // stream ID
	Off  uint64 // STREAM and CREDIT: offset; WINDOWS: window of the connection
	Last bool   // STREAM: end of the stream
	Data []byte // STREAM, DATAGRAM, OPEN, REPAIR
	Code byte   // RESET

	// MEMBER and REPAIR: the stripe.
	First uint64
	Index int
	Swift bool

	// REPAIR.
	Span  uint64
	Count int // number of packets in the stripe
	Whole bool
	Seed  uint32

	Tally Tally
}

// Tally acknowledges numbered packets.
type Tally struct {
	Highest uint64
	Settled uint64 // below this number packets are not waited for any more
	Next    uint64 // below this number all packets have arrived
	Stripes []StripeState
	More    bool // there are more stripes than listed
}

// StripeState is what the receiver has of a stripe.
type StripeState struct {
	First            uint64
	Whole            bool
	Packets, Repairs int
}

// MuxPacket is a parsed stream layer packet.
type MuxPacket struct {
	Status []MuxFrame
	Number uint64 // zero if there are only status frames
	Mark   uint64
	Frames []MuxFrame
	Body   []byte // the packet without status frames, which is what repairs are made of
}

// ParseMuxPacket parses a packet into p, reusing its slices.
func ParseMuxPacket(b []byte, p *MuxPacket) error {
	*p = MuxPacket{Status: p.Status[:0], Frames: p.Frames[:0]}
	r := reader{b: b}
	if len(b) > 0 && b[0] == muxStatus {
		r.b = b[1:]
		status := reader{b: r.bytes(r.varint())}
		for len(status.b) > 0 && !status.bad && !r.bad {
			f := MuxFrame{Type: byte(status.uint(1))}
			switch f.Type {
			case MuxTally:
				status.tally(&f.Tally)
			case MuxAgain:
				status.varint()
			case MuxWays:
				for n := status.varint(); n > 0 && !status.bad; n-- {
					status.uint(1)
					status.varint()
				}
			case MuxGone, MuxCopy:
			default:
				return ErrMalformed
			}
			p.Status = append(p.Status, f)
		}
		if r.bad || status.bad {
			return ErrMalformed
		}
		if len(r.b) == 0 {
			return nil
		}
	}
	p.Body = r.b
	p.Number = r.varint()
	distance := r.varint()
	if r.bad || p.Number == 0 || p.Number >= 1<<62 || distance > p.Number {
		return ErrMalformed
	}
	p.Mark = p.Number - distance
	for len(r.b) > 0 && !r.bad {
		if !r.frame(p) {
			return ErrMalformed
		}
	}
	if r.bad {
		return ErrMalformed
	}
	return nil
}

func (r *reader) frame(p *MuxPacket) bool {
	f := MuxFrame{Type: byte(r.uint(1))}
	switch f.Type {
	case MuxStream:
		f.Last = r.uint(1)&flagLast != 0
		f.ID, f.Off = r.varint(), r.varint()
		f.Data = r.bytes(r.varint())
	case lastStream, lastStream | flagLast, lastStream | flagSwift, lastStream | flagLast | flagSwift:
		member := MuxFrame{Type: MuxMember, Swift: f.Type&flagSwift != 0}
		f.Type, f.Last = MuxStream, f.Type&flagLast != 0
		f.ID, f.Off = r.varint(), r.varint()
		if len(r.b) < stripeTail {
			return false
		}
		f.Data = r.bytes(uint64(len(r.b) - stripeTail))
		member.Index = int(r.uint(1))
		member.First = below(p.Number, r.uint(2))
		p.Frames = append(p.Frames, f, member)
		return true
	case MuxCredit:
		f.ID, f.Off = r.varint(), r.varint()
	case MuxWindows:
		f.Span, f.Off = r.varint(), r.varint()
	case MuxReset:
		f.ID, f.Code = r.varint(), byte(r.uint(1))
	case MuxOpen:
		f.ID = r.varint()
		f.Data = r.bytes(r.uint(1))
	case MuxPing:
	case MuxPace:
		f.ID, f.Off, f.Span = r.varint(), r.varint(), r.varint()
	case MuxDatagram:
		f.ID = r.varint()
		f.Data = r.bytes(r.varint())
	case MuxMember, swiftMember:
		f.Type, f.Swift = MuxMember, f.Type == swiftMember
		f.Index = int(min(r.varint(), MaxStripe))
		f.First = below(p.Number, r.varint())
	case MuxRepair, swiftRepair, wholeRepair:
		f.Swift, f.Whole = f.Type == swiftRepair, f.Type == wholeRepair
		f.First, f.Span = r.varint(), r.varint()
		count := r.varint()
		if f.Swift {
			count, f.Whole = count>>1, count&1 != 0
		}
		f.Type, f.Count = MuxRepair, int(min(count, MaxStripe+1))
		f.Seed = uint32(r.uint(4))
		f.Data = r.bytes(r.varint())
	case lastRepair, lastRepair | flagWhole, lastRepair | flagSwift, lastRepair | flagWhole | flagSwift:
		f.Swift, f.Whole = f.Type&flagSwift != 0, f.Type&flagWhole != 0
		f.Type = MuxRepair
		f.First, f.Span = below(p.Number, r.uint(3)), r.uint(2)
		f.Count = int(r.uint(1)) + 1
		f.Seed = RepairSeed(0, uint32(r.uint(2)))
		f.Data = r.bytes(uint64(len(r.b)))
	default:
		return false
	}
	p.Frames = append(p.Frames, f)
	return true
}

// below returns n - distance, or 0 if that is negative.
func below(n, distance uint64) uint64 { return n - min(distance, n) }

func (r *reader) tally(t *Tally) {
	t.Highest = r.varint()
	settled, next, count := r.varint(), r.varint(), r.varint()
	if r.bad || t.Highest >= 1<<62 || settled > t.Highest+1 || next > t.Highest+1 || count>>1 > maxStripes {
		r.bad = true
		return
	}
	t.Settled, t.Next, t.More = t.Highest+1-settled, t.Highest+1-next, count&1 != 0
	for i := range count >> 1 {
		distance := r.varint()
		h := StripeState{First: below(t.Highest, distance)}
		if i > 0 {
			before := t.Stripes[i-1].First
			if distance == 0 || distance > t.Highest-before {
				r.bad = true
				return
			}
			h.First = before + distance
		}
		if packets := r.varint(); packets == 0 {
			h.Whole = true
		} else {
			h.Packets, h.Repairs = int(min(packets-1, MaxStripe)), int(min(r.varint(), 1<<16))
		}
		if r.bad || h.First == 0 {
			r.bad = true
			return
		}
		t.Stripes = append(t.Stripes, h)
	}
}

// AppendTally appends as much of a tally as fits into size bytes.
func AppendTally(b []byte, t *Tally, size int) []byte {
	b = binary.AppendUvarint(append(b, MuxTally), t.Highest)
	b = binary.AppendUvarint(b, t.Highest+1-t.Settled)
	b = binary.AppendUvarint(b, t.Highest+1-t.Next)

	stripes := make([]byte, 0, 64)
	count, more := uint64(0), t.More
	room := size - len(b) - 2
	before := t.Highest
	for i, h := range t.Stripes {
		s := stripes
		if i == 0 {
			s = binary.AppendUvarint(s, before-h.First)
		} else {
			s = binary.AppendUvarint(s, h.First-before)
		}
		if h.Whole {
			s = append(s, 0)
		} else {
			s = binary.AppendUvarint(binary.AppendUvarint(s, uint64(h.Packets)+1), uint64(h.Repairs))
		}
		if len(s) > room || count == maxStripes {
			more = true
			break
		}
		stripes, before = s, h.First
		count++
	}
	count <<= 1
	if more {
		count |= 1
	}
	return append(binary.AppendUvarint(b, count), stripes...)
}

// AppendStatus appends the first part of a packet, unless there are no status frames.
func AppendStatus(b, status []byte) []byte {
	if len(status) == 0 {
		return b
	}
	return append(binary.AppendUvarint(append(b, muxStatus), uint64(len(status))), status...)
}

// AppendMuxHeader appends the header of the second part of a packet.
func AppendMuxHeader(b []byte, number, mark uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(b, number), number-mark)
}

func AppendOpen(b []byte, id uint64, address string) []byte {
	b = binary.AppendUvarint(append(b, MuxOpen), id)
	return append(append(b, byte(len(address))), address...)
}

// AppendStream appends the header of a STREAM frame, which has to be followed by size bytes.
func AppendStream(b []byte, id, offset uint64, size int, last bool) []byte {
	flags := byte(0)
	if last {
		flags = flagLast
	}
	b = binary.AppendUvarint(binary.AppendUvarint(append(b, MuxStream, flags), id), offset)
	return binary.AppendUvarint(b, uint64(size))
}

func AppendCredit(b []byte, id, offset uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(append(b, MuxCredit), id), offset)
}

func AppendReset(b []byte, id uint64, code byte) []byte {
	return append(binary.AppendUvarint(append(b, MuxReset), id), code)
}

func AppendDatagram(b []byte, id uint64, data []byte) []byte {
	b = binary.AppendUvarint(append(b, MuxDatagram), id)
	return append(binary.AppendUvarint(b, uint64(len(data))), data...)
}

func AppendMember(b []byte, index int, distance uint64, swift bool) []byte {
	kind := byte(MuxMember)
	if swift {
		kind = swiftMember
	}
	return binary.AppendUvarint(binary.AppendUvarint(append(b, kind), uint64(index)), distance)
}

// Maximum sizes of frames without their data.
const (
	MaxOpenOverhead    = 1 + 9 + 1
	MaxStreamOverhead  = 2 + 9 + 9 + 2
	MaxMemberSize      = 1 + 2 + 2
	MuxRepairOverhead  = repairHeader + RepairOverhead
	maxShortRepairSpan = 1<<24 - 1
)

// StripeRepair describes a repair of a stripe.
type StripeRepair struct {
	First, Span  uint64
	Count        int // number of packets in the stripe
	Index        uint32
	Swift, Whole bool
	Sources      [][]byte
}

// Append appends the REPAIR frame. It has to be the end of the packet with the given number.
func (r *StripeRepair) Append(b []byte, number uint64) []byte {
	kind := byte(lastRepair)
	if r.Whole {
		kind |= flagWhole
	}
	if r.Swift {
		kind |= flagSwift
	}
	distance := min(number-r.First, maxShortRepairSpan)
	b = append(b, kind, byte(distance>>16), byte(distance>>8), byte(distance))
	b = binary.BigEndian.AppendUint16(b, uint16(r.Span))
	b = binary.BigEndian.AppendUint16(append(b, byte(r.Count-1)), uint16(r.Index))
	return AppendRepair(b, r.Sources, RepairSeed(0, r.Index), StripeCoefficients)
}

// Halves returns the sources for repairs of half packets. A missing packet, which is nil, becomes two missing
// sources.
func Halves(packets [][]byte) [][]byte {
	halves := make([][]byte, 0, 2*len(packets))
	for _, p := range packets {
		half := (len(p) + 1) / 2
		if p == nil {
			halves = append(halves, nil, nil)
		} else {
			halves = append(halves, p[:half:half], p[half:])
		}
	}
	return halves
}

// MayStart reports whether the packet can be the first one that is seen of a connection.
func (p *MuxPacket) MayStart() bool { return p.Mark == 1 }

// IsOnlyGone reports whether the packet has nothing but GONE frames.
func (p *MuxPacket) IsOnlyGone() bool {
	return p.Number == 0 && !slices.ContainsFunc(p.Status, func(f MuxFrame) bool { return f.Type != MuxGone })
}
