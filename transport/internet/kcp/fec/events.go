package fec

import "encoding/binary"

// Events run synchronously inside Decode. Implementations must not re-enter
// the codec. Only groups of known length can be counted without guessing.
type Events interface {
	Recovered(groupID uint32, index uint16, packet []byte)
	OnFECUnrecovered(groupID uint32, lost int)
}

func (c *Codec) SetEvents(e Events) { c.mu.Lock(); defer c.mu.Unlock(); c.events = e }
func (g *group) retire(e Events) {
	if e != nil && !g.done && g.count > g.received {
		e.OnFECUnrecovered(g.id, g.count-g.received)
	}
}
func (c *Codec) Feedback(recovered, lost uint32) []byte {
	h := c.base
	h.Feedback = true
	var b [8]byte
	binary.BigEndian.PutUint32(b[:], recovered)
	binary.BigEndian.PutUint32(b[4:], lost)
	return frame(h, b[:])
}
