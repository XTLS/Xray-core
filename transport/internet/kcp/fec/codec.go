package fec

import (
	"encoding/binary"
	"errors"
	"sync"
)

// FECCodec encodes one complete or shortened group. Decode returns only
// newly delivered packets (originals and repairs), never aliases the input,
// and reports completion of this group. Use one instance per conversation.
type FECCodec interface {
	Encode(pkts [][]byte) ([][]byte, error)
	Decode(shard []byte) (recovered [][]byte, done bool, err error)
	Close() error
}

var _ FECCodec = (*Codec)(nil)

var ErrClosed = errors.New("fec: codec closed")

// Configured MTU is the available UDP payload after outer framing, not IP MTU.
type Codec struct {
	mu     sync.Mutex
	base   Header
	mtu    int
	matrix [][]byte
	rq     *fountain
	next   uint32
	rx     window
	closed bool
	events Events
}

func NewLDPC(k, p, mtu int, conv uint16) (*Codec, error) {
	c, err := newCodec(k, p, mtu, conv)
	if err == nil {
		c.matrix = buildLDPC(k, p)
	}
	return c, err
}

func newCodec(k, p, mtu int, conv uint16) (*Codec, error) {
	if k < 1 || k > MaxDataShards || p < 1 || p > MaxParityShards || mtu <= HeaderSize+PrefixSize || mtu > 65507 {
		return nil, ErrInvalidConfig
	}
	return &Codec{
		base: Header{Version: Version, Codec: TypeLDPC, DataShards: uint8(k), ParityShards: uint8(p), Conversation: conv},
		mtu:  mtu,
	}, nil
}

func (c *Codec) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, g := range c.rx.slots {
		if g != nil {
			g.retire(c.events)
		}
	}
	c.events = nil
	c.closed = true
	c.rx = window{}
	c.matrix = nil
	return nil
}

func (c *Codec) MaxPacketSize() int { return c.mtu - HeaderSize - PrefixSize }

func symbol(pkt []byte) []byte {
	b := make([]byte, PrefixSize+len(pkt))
	binary.BigEndian.PutUint16(b, uint16(len(pkt)))
	copy(b[PrefixSize:], pkt)
	return b
}

func (c *Codec) Encode(pkts [][]byte) ([][]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	h := c.base
	if len(pkts) == 0 || len(pkts) > int(h.DataShards) {
		return nil, ErrInvalidShard
	}
	width := 0
	for _, pkt := range pkts {
		if len(pkt) == 0 || len(pkt) > c.MaxPacketSize() {
			return nil, ErrPayloadLength
		}
		width = max(width, PrefixSize+len(pkt))
	}
	h.GroupID = c.next
	c.next++
	h.RealCount = uint8(len(pkts))
	out := make([][]byte, 0, len(pkts)+len(c.matrix))
	data := make([][]byte, len(pkts))
	for i, pkt := range pkts {
		h.ShardIndex = uint16(i)
		data[i] = symbol(pkt)
		out = append(out, frame(h, data[i]))
	}
	h.Repair = true
	for r, row := range c.matrix {
		h.ShardIndex = uint16(h.DataShards) + uint16(r)
		out = append(out, frame(h, combine(row, data, width)))
	}
	return out, nil
}

// Bypass carries a retransmission or control segment without advancing the
// group sequence. Keep K and P on the wire even when all traffic is control.
func (c *Codec) Bypass(pkt []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	if len(pkt) == 0 || len(pkt) > c.mtu-HeaderSize {
		return nil, ErrPayloadLength
	}
	h := c.base
	h.Bypass = true
	return frame(h, pkt), nil
}

func (c *Codec) Decode(shard []byte) ([][]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, false, ErrClosed
	}
	if len(shard) > c.mtu {
		return nil, false, ErrPayloadLength
	}
	h, body, err := ParseHeader(shard)
	if err != nil {
		return nil, false, err
	}
	if h.Codec != c.base.Codec {
		return nil, false, ErrCodecMismatch
	}
	if h.DataShards != c.base.DataShards || h.ParityShards != c.base.ParityShards {
		return nil, false, ErrConfigMismatch
	}
	if h.Conversation != c.base.Conversation {
		return nil, false, ErrInvalidShard
	}
	if h.Feedback {
		return nil, true, nil
	}
	if h.Bypass {
		return [][]byte{append([]byte(nil), body...)}, true, nil
	}
	g := c.rx.get(h.GroupID, c.events)
	if g == nil || g.done {
		return nil, true, nil
	}
	out, err := g.accept(h, body, c)
	if err != nil {
		return nil, false, err
	}
	if c.events != nil && g.done && len(g.missing) != 0 {
		for i, index := range g.missing {
			c.events.Recovered(h.GroupID, uint16(index), out[len(out)-len(g.missing)+i])
		}
	}
	if g.done {
		*g = group{id: g.id, done: true}
	}
	return out, g.done, nil
}
