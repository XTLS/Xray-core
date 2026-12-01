package noise

import (
	"strconv"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func (c *Config) WrapPacketConnClient(conn net.PacketConn, dest *net.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return NewConnClient(c, conn)
}

func (c *Config) WrapPacketConnServer(conn net.PacketConn, addr net.Addr, lc *finalmask.ListenConfig) (net.PacketConn, error) {
	return NewConnServer(c, conn)
}

type Segment_Kind int32

const (
	Segment_BYTES        Segment_Kind = 0
	Segment_RANDOM       Segment_Kind = 1
	Segment_RANDOM_ASCII Segment_Kind = 2
	Segment_RANDOM_DIGIT Segment_Kind = 3
	Segment_TIMESTAMP    Segment_Kind = 4
	Segment_COUNTER      Segment_Kind = 5
	Segment_NONCE        Segment_Kind = 6
)

func (x Segment_Kind) String() string {
	switch x {
	case Segment_BYTES:
		return "BYTES"
	case Segment_RANDOM:
		return "RANDOM"
	case Segment_RANDOM_ASCII:
		return "RANDOM_ASCII"
	case Segment_RANDOM_DIGIT:
		return "RANDOM_DIGIT"
	case Segment_TIMESTAMP:
		return "TIMESTAMP"
	case Segment_COUNTER:
		return "COUNTER"
	case Segment_NONCE:
		return "NONCE"
	}
	return strconv.Itoa(int(x))
}

type Segment struct {
	Kind    Segment_Kind `json:"kind,omitempty"`
	Bytes   []byte       `json:"bytes,omitempty"`
	MinSize int64        `json:"minSize,omitempty"`
	MaxSize int64        `json:"maxSize,omitempty"`
}

type Item struct {
	RandMin      int64      `json:"randMin,omitempty"`
	RandMax      int64      `json:"randMax,omitempty"`
	RandRangeMin int32      `json:"randRangeMin,omitempty"`
	RandRangeMax int32      `json:"randRangeMax,omitempty"`
	Packet       []byte     `json:"packet,omitempty"`
	DelayMin     int64      `json:"delayMin,omitempty"`
	DelayMax     int64      `json:"delayMax,omitempty"`
	Segments     []*Segment `json:"segments,omitempty"`
}

type Config struct {
	ResetMin int64   `json:"resetMin,omitempty"`
	ResetMax int64   `json:"resetMax,omitempty"`
	Items    []*Item `json:"items,omitempty"`
	Script   string  `json:"script,omitempty"`
}
