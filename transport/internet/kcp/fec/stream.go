package fec

// Source emits a systematic shard immediately, before the group size is
// known. Encode on the same codec seals the group with its actual size.
// The caller serializes these operations and retains the original packets.
func (c *Codec) Source(index int, pkt []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	if index < 0 || index >= int(c.base.DataShards) || len(pkt) == 0 || len(pkt) > c.MaxPacketSize() {
		return nil, ErrInvalidShard
	}
	h := c.base
	h.GroupID = c.next
	h.ShardIndex = uint16(index)
	return frame(h, symbol(pkt)), nil
}
