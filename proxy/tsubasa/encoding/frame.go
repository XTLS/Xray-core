package encoding

import (
	"encoding/binary"
	"iter"
)

// The first byte of a frame is its type, with two flags (section 5).
const (
	flagFields = 0x80 // the frame is followed by fields
	flagReport = 0x40 // the sender requests a report of the path

	frameTypeMask = 0x3f
)

// Frame types. The ones that are missing here carry IP packets, or are for relays and mesh networks.
const (
	FrameNone        = 0x00
	FrameData        = 0x01
	FrameFrag        = 0x02
	FrameKeepalive   = 0x03
	FrameProbeReq    = 0x04
	FrameProbe       = 0x05
	FrameNack        = 0x0d
	FrameKEM         = 0x0e
	FrameStream      = 0x0f
	FrameStreamShort = 0x13
	FrameDataShort   = 0x14
	FrameSource      = 0x17
	FrameRepair      = 0x18
)

// Tags of fields (section 5.2). Those from FieldDeclarations on are declarations, whose values start with a
// version.
const (
	FieldReport       = 0x01
	FieldSeen         = 0x02
	FieldDeclarations = 0x10
	FieldSizes        = 0x11
	FieldCarry        = 0x12
	FieldPorts        = 0x13
	FieldReportEvery  = 0x17
)

const (
	streamHeader      = 7
	streamShortHeader = 2
	probeHeader       = 7

	// FieldsOverhead is the size that fields take in addition to their own.
	FieldsOverhead = 2
	// ReportSize is the size of a report field without the bitmap of received packets.
	ReportSize = 2 + reportSize
	// CameSize is the size of that bitmap.
	CameSize = 16

	reportSize = 1 + 8 + 8 + 8 + 8 + 4
)

// Frame is a parsed frame. Its slices refer to the packet it was parsed from.
type Frame struct {
	Type   byte
	Report bool   // a report of the path is requested
	Fields []byte // the fields after the frame

	Token uint32 // FrameStream: the stream connection; FrameStreamShort: the last byte of the token
	Data  []byte // the payload, depending on the type
	Round uint32 // FrameProbeReq, FrameProbe

	Number   uint32    // FrameSource: the low 24 bits of its number; FrameRepair: the low 16 bits of the last SOURCE it covers
	How      uint16    // FrameRepair: which SOURCEs it covers, and with which coefficients
	Fragment Fragment  // FrameFrag
	Requests []Request // FrameNack

	Probes []Probe // FrameProbeReq
	KEM    KEMFrame
}

// Probe requests Count probes in datagrams of Size bytes.
type Probe struct {
	Size  int
	Count int
}

// KEMFrame is a fragment of the post-quantum exchange.
type KEMFrame struct {
	Kind, N, Index byte
	Seed           uint32
	Data           []byte
}

// ParseFrame parses the content of a packet. An unknown type is not an error, and only its fields are parsed.
func ParseFrame(b []byte) (f Frame, err error) {
	if len(b) == 0 {
		return f, ErrShort
	}
	f.Type, f.Report = b[0]&frameTypeMask, b[0]&flagReport != 0
	if b[0]&flagFields != 0 {
		end := len(b) - FieldsOverhead
		if end < 1 {
			return f, ErrShort
		}
		size := int(binary.BigEndian.Uint16(b[end:]))
		if size > end-1 {
			return f, ErrMalformed
		}
		f.Fields, b = b[end-size:end], b[:end-size]
	}
	switch f.Type {
	case FrameKeepalive:
		f.Data = b[1:]
	case FrameProbeReq:
		if len(b) < 6 || len(b) < 6+3*int(b[5]) {
			return f, ErrShort
		}
		f.Round = binary.BigEndian.Uint32(b[1:])
		for p := range int(b[5]) {
			p := b[6+3*p:]
			f.Probes = append(f.Probes, Probe{Size: int(binary.BigEndian.Uint16(p)), Count: int(p[2])})
		}
	case FrameProbe:
		if len(b) < probeHeader {
			return f, ErrShort
		}
		f.Round = binary.BigEndian.Uint32(b[1:])
	case FrameKEM:
		if len(b) < kemHeader || len(b) < kemHeader+int(b[8]) {
			return f, ErrShort
		}
		f.KEM = KEMFrame{Kind: b[1], N: b[2], Index: b[3], Seed: binary.BigEndian.Uint32(b[4:]), Data: b[kemHeader:][:b[8]]}
	case FrameStream:
		if len(b) < streamHeader || len(b) < streamHeader+int(binary.BigEndian.Uint16(b[1:])) {
			return f, ErrShort
		}
		f.Token, f.Data = binary.BigEndian.Uint32(b[3:]), b[streamHeader:][:binary.BigEndian.Uint16(b[1:])]
	case FrameStreamShort:
		if len(b) < streamShortHeader {
			return f, ErrShort
		}
		f.Token, f.Data = uint32(b[1]), b[streamShortHeader:]
	case FrameData, FrameDataShort, FrameFrag, FrameSource, FrameRepair, FrameNack:
		return f, f.parseDatagram(b)
	}
	return f, nil
}

// StreamOverhead returns the size of the header of a STREAM frame (sections 5 and 5.11).
func StreamOverhead(short bool) int {
	if short {
		return streamShortHeader
	}
	return streamHeader
}

// AppendStreamHeader appends the header of a STREAM frame for a packet of size bytes. The short form requires
// that the peer has used the token too, and the packet has to be the end of the frame.
func AppendStreamHeader(b []byte, token uint32, size int, short bool) []byte {
	if short {
		return append(b, FrameStreamShort, byte(token))
	}
	b = binary.BigEndian.AppendUint16(append(b, FrameStream), uint16(size))
	return binary.BigEndian.AppendUint32(b, token)
}

// AppendProbe appends a PROBE frame for a datagram of size bytes.
func AppendProbe(b []byte, round uint32, size int) []byte {
	b = binary.BigEndian.AppendUint32(append(b, FrameProbe), round)
	return binary.BigEndian.AppendUint16(b, uint16(size))
}

// AppendFields appends fields to the frame that starts at start.
func AppendFields(b []byte, start int, fields []byte) []byte {
	if len(fields) == 0 {
		return b
	}
	b[start] |= flagFields
	return binary.BigEndian.AppendUint16(append(b, fields...), uint16(len(fields)))
}

// RequestReport sets the flag that requests a report of the path in a frame.
func RequestReport(b []byte) { b[0] |= flagReport }

// Fields iterates over the tags and values of fields. It stops at the first truncated one.
func Fields(b []byte) iter.Seq2[byte, []byte] {
	return func(yield func(byte, []byte) bool) {
		for len(b) >= 2 && len(b) >= 2+int(b[1]) {
			tag, value := b[0], b[2:2+int(b[1])]
			b = b[2+len(value):]
			if !yield(tag, value) {
				return
			}
		}
	}
}

// AppendDeclaration appends a declaration field.
func AppendDeclaration(b []byte, tag byte, version uint16, value []byte) []byte {
	b = append(b, tag, byte(2+len(value)))
	return append(binary.BigEndian.AppendUint16(b, version), value...)
}

// Report tells what an end has received on a path (section 5.3).
type Report struct {
	Path    uint8
	Highest Counter
	Packets uint64 // in total
	Bytes   uint64 // in total
	At      uint64 // when Highest arrived, by the clock of the sender of the report, in microseconds
	Held    uint32 // microseconds from that to the sending of the report

	// Came is a bitmap of the last 128 packets, or zero if it is not included. The lowest bit is Highest.
	Came [2]uint64
}

func AppendReport(b []byte, r *Report) []byte {
	came := r.Came != [2]uint64{}
	size := reportSize
	if came {
		size += CameSize
	}
	b = append(b, FieldReport, byte(size), r.Path)
	b = binary.BigEndian.AppendUint64(b, uint64(r.Highest))
	b = binary.BigEndian.AppendUint64(b, r.Packets)
	b = binary.BigEndian.AppendUint64(b, r.Bytes)
	b = binary.BigEndian.AppendUint64(b, r.At)
	b = binary.BigEndian.AppendUint32(b, r.Held)
	if came {
		b = binary.BigEndian.AppendUint64(b, r.Came[0])
		b = binary.BigEndian.AppendUint64(b, r.Came[1])
	}
	return b
}

func ParseReport(b []byte) (r Report, ok bool) {
	if len(b) < reportSize || b[0] >= MaxPaths {
		return r, false
	}
	r = Report{
		Path:    b[0],
		Highest: Counter(binary.BigEndian.Uint64(b[1:])),
		Packets: binary.BigEndian.Uint64(b[9:]),
		Bytes:   binary.BigEndian.Uint64(b[17:]),
		At:      binary.BigEndian.Uint64(b[25:]),
		Held:    binary.BigEndian.Uint32(b[33:]),
	}
	if len(b) >= reportSize+CameSize {
		r.Came = [2]uint64{binary.BigEndian.Uint64(b[37:]), binary.BigEndian.Uint64(b[45:])}
	}
	return r, true
}
