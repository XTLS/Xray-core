// Package fec implements forward error correction for mKCP.
//
// The package is self-contained and only depends on the Go standard library.
// A systematic LDPC group contains unmodified packets with protected length
// prefixes and repair symbols. RaptorQ uses the same framing.
package fec

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
)

const (
	// HeaderSize includes the CRC32C covering metadata and payload.
	HeaderSize = 18

	// Version is the current FEC header version.
	Version = 1

	// PrefixSize counts the original packet length protected by parity.
	PrefixSize = 2

	MaxDataShards   = 64
	MaxParityShards = 64
)

// CodecType identifies the FEC codec carried in a packet.
type CodecType uint8

const (
	// TypeLDPC is the fixed-rate LDPC codec.
	TypeLDPC CodecType = 0
	// TypeRaptorQ is the fountain (RaptorQ-style) codec.
	TypeRaptorQ CodecType = 1
)

func (t CodecType) String() string {
	switch t {
	case TypeLDPC:
		return "ldpc"
	case TypeRaptorQ:
		return "raptorq"
	default:
		return "unknown"
	}
}

// ParseCodecType parses a configuration codec name.
func ParseCodecType(s string) (CodecType, bool) {
	switch s {
	case "", "ldpc":
		return TypeLDPC, true
	case "raptorq":
		return TypeRaptorQ, true
	default:
		return 0, false
	}
}

// Header flags (low two bits of byte 0).
const (
	flagRepair uint8 = 1 << 0
	flagBypass uint8 = 1 << 1
)

// Header is the fixed-length FEC header.
//
// Byte layout (big-endian):
//
//	0      : version (high nibble) | codec (bits 3..2) | flags (bits 1..0)
//	1..4   : groupID
//	5..6   : shardIndex (data: 0..K-1, repair: ESI = K + repairIndex)
//	7      : dataShards (K)
//	8      : parityShards (initial repair count)
//	9..10  : payloadLen
//	11     : realCount (number of real data shards in the group; 0 on
//	         data shards emitted before the group is closed)
//	12..13 : conversation (KCP conv, allows demultiplexing before decoding)
type Header struct {
	Version      uint8
	Codec        CodecType
	Repair       bool
	Feedback     bool
	Bypass       bool
	GroupID      uint32
	ShardIndex   uint16
	DataShards   uint8
	ParityShards uint8
	PayloadLen   uint16
	RealCount    uint8
	Conversation uint16
}

// Errors returned by the FEC package.
var (
	ErrShortHeader    = errors.New("fec: packet shorter than header")
	ErrHeaderVersion  = errors.New("fec: unsupported header version")
	ErrCorruptHeader  = errors.New("fec: corrupt header")
	ErrPayloadLength  = errors.New("fec: payload length does not match header")
	ErrCodecMismatch  = errors.New("fec: codec type mismatch between peers")
	ErrConfigMismatch = errors.New("fec: shard configuration mismatch between peers")
	ErrInvalidConfig  = errors.New("fec: invalid configuration")
	ErrDecodeFailed   = errors.New("fec: not enough symbols to recover group")
	ErrGroupNotFound  = errors.New("fec: unknown group")
	ErrInvalidShard   = errors.New("fec: invalid shard")
	ErrInvalidTrailer = errors.New("fec: invalid data shard length trailer")
)

// CRC32C detects accidental corruption, not forgery. Bytes 14..17 are
// skipped when computing the checksum, so no scratch copy is necessary.
var crcTable = crc32.MakeTable(crc32.Castagnoli)

func checksum(b []byte) uint32 {
	return crc32.Update(crc32.Checksum(b[:14], crcTable), crcTable, b[HeaderSize:])
}

func frame(h Header, payload []byte) []byte {
	b := make([]byte, HeaderSize+len(payload))
	copy(b[HeaderSize:], payload)
	h.PayloadLen = uint16(len(payload))
	codec := byte(h.Codec) & 0x3
	var flags uint8
	if h.Repair {
		flags |= flagRepair
	}
	if h.Bypass {
		flags |= flagBypass
	}
	if h.Feedback {
		flags = flagRepair | flagBypass
	}
	b[0] = (Version << 4) | (codec << 2) | (flags & 0x3)
	binary.BigEndian.PutUint32(b[1:5], h.GroupID)
	binary.BigEndian.PutUint16(b[5:7], h.ShardIndex)
	b[7] = h.DataShards
	b[8] = h.ParityShards
	binary.BigEndian.PutUint16(b[9:11], h.PayloadLen)
	b[11] = h.RealCount
	binary.BigEndian.PutUint16(b[12:14], h.Conversation)
	binary.BigEndian.PutUint32(b[14:18], checksum(b))
	return b
}

// ParseHeader validates raw and splits it into the header and its payload.
// The returned payload aliases raw.
func ParseHeader(raw []byte) (Header, []byte, error) {
	if len(raw) < HeaderSize {
		return Header{}, nil, ErrShortHeader
	}
	b0 := raw[0]
	if b0>>4 != Version {
		return Header{}, nil, ErrHeaderVersion
	}
	codecBits := (b0 >> 2) & 0x3
	if codecBits > byte(TypeRaptorQ) {
		return Header{}, nil, ErrCorruptHeader
	}
	flags := b0 & 0x3
	feedback := flags == flagRepair|flagBypass
	if feedback {
		flags = 0
	}
	h := Header{
		Version: Version,
		Codec:   CodecType(codecBits), Feedback: feedback,
		Repair:       flags&flagRepair != 0,
		Bypass:       flags&flagBypass != 0,
		GroupID:      binary.BigEndian.Uint32(raw[1:5]),
		ShardIndex:   binary.BigEndian.Uint16(raw[5:7]),
		DataShards:   raw[7],
		ParityShards: raw[8],
		PayloadLen:   binary.BigEndian.Uint16(raw[9:11]),
		RealCount:    raw[11],
		Conversation: binary.BigEndian.Uint16(raw[12:14]),
	}
	body := raw[HeaderSize:]
	if len(body) != int(h.PayloadLen) {
		return Header{}, nil, ErrPayloadLength
	}
	if binary.BigEndian.Uint32(raw[14:18]) != checksum(raw) || len(body) == 0 {
		return Header{}, nil, ErrCorruptHeader
	}
	if h.DataShards == 0 || int(h.DataShards) > MaxDataShards ||
		h.ParityShards == 0 || int(h.ParityShards) > MaxParityShards {
		return Header{}, nil, ErrCorruptHeader
	}
	if feedback {
		if len(body) != 8 || h.RealCount != 0 || h.GroupID != 0 || h.ShardIndex != 0 {
			return Header{}, nil, ErrCorruptHeader
		}
		return h, body, nil
	}
	if h.Bypass {
		if h.GroupID != 0 || h.ShardIndex != 0 || h.RealCount != 0 {
			return Header{}, nil, ErrCorruptHeader
		}
		return h, body, nil
	}
	if len(body) <= PrefixSize || h.RealCount > h.DataShards {
		return Header{}, nil, ErrCorruptHeader
	}
	if h.Repair {
		if int(h.ShardIndex) < int(h.DataShards) {
			return Header{}, nil, ErrCorruptHeader
		}
		if h.Codec == TypeLDPC && int(h.ShardIndex) >= int(h.DataShards)+int(h.ParityShards) {
			return Header{}, nil, ErrCorruptHeader
		}
		if h.RealCount == 0 {
			return Header{}, nil, ErrCorruptHeader
		}
	} else {
		if h.ShardIndex >= uint16(h.DataShards) || (h.RealCount != 0 && h.ShardIndex >= uint16(h.RealCount)) {
			return Header{}, nil, ErrCorruptHeader
		}
		if int(binary.BigEndian.Uint16(body)) != len(body)-PrefixSize {
			return Header{}, nil, ErrPayloadLength
		}
	}
	return h, body, nil
}
