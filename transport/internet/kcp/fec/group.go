package fec

import (
	"bytes"
	"encoding/binary"
)

// Retire groups in sequence space, not arrival order. A completed slot is
// a tombstone until it falls out of the reorder window, including at wrap.
const windowSize = 64

type window struct {
	started bool
	latest  uint32
	slots   [windowSize]*group
}

func (w *window) get(id uint32, events Events) *group {
	if !w.started {
		w.started, w.latest = true, id
	} else if delta := int32(id - w.latest); delta > 0 {
		for j := uint32(1); j <= min(uint32(delta), uint32(windowSize)); j++ {
			slot := &w.slots[(w.latest+j)%windowSize]
			if *slot != nil {
				(*slot).retire(events)
			}
			*slot = nil
		}
		w.latest = id
	} else if delta <= -windowSize {
		return nil
	}
	slot := &w.slots[id%windowSize]
	if *slot == nil {
		*slot = &group{id: id}
	}
	return *slot
}

type group struct {
	id                                      uint32
	done                                    bool
	count, received, parity, width, longest int
	missing                                 []int
	data, repair                            [][]byte
	rows                                    [][]byte
	extra                                   map[uint16]int
}

func (g *group) accept(h Header, body []byte, c *Codec) ([][]byte, error) {
	if g.data == nil {
		g.data = make([][]byte, h.DataShards)
		g.repair = make([][]byte, h.ParityShards)
		g.rows = c.matrix
	}
	idx := int(h.ShardIndex)
	count := g.count
	if h.RealCount != 0 {
		if count != 0 && count != int(h.RealCount) {
			return nil, ErrInvalidShard
		}
		count = int(h.RealCount)
		for _, b := range g.data[count:] {
			if b != nil {
				return nil, ErrInvalidShard
			}
		}
	}
	if count == 0 && !h.Repair && idx == len(g.data)-1 {
		count = len(g.data)
	}
	var slot *[]byte
	if h.Repair {
		if (g.width != 0 && g.width != len(body)) || g.longest > len(body) {
			return nil, ErrPayloadLength
		}
		r := idx - len(g.data)
		if r >= len(c.matrix) {
			if c.rq == nil {
				return nil, ErrInvalidShard
			}
			pos, seen := g.extra[h.ShardIndex]
			if !seen {
				// Keep enough extra symbols for a full replacement block
				// plus a small rank margin, regardless of the ESI.
				if len(g.extra) >= len(g.data)+8 {
					return nil, ErrInvalidShard
				}
				if g.extra == nil {
					g.extra = make(map[uint16]int)
				}
				pos = len(g.repair)
				g.extra[h.ShardIndex] = pos
				g.repair = append(g.repair, nil)
				g.rows = append(g.rows, c.rq.row(r))
			}
			r = pos
		}
		slot = &g.repair[r]
	} else {
		if count != 0 && idx >= count {
			return nil, ErrInvalidShard
		}
		if g.width != 0 && len(body) > g.width {
			return nil, ErrPayloadLength
		}
		slot = &g.data[idx]
	}
	if *slot != nil {
		if !bytes.Equal(*slot, body) {
			return nil, ErrInvalidShard
		}
		return nil, nil
	}
	g.count = count
	*slot = bytes.Clone(body)
	var out [][]byte
	if h.Repair {
		g.width = len(body)
		g.parity++
	} else {
		g.longest = max(g.longest, len(body))
		g.received++
		out = append(out, bytes.Clone(body[PrefixSize:]))
	}
	if count == 0 || g.received+g.parity < count {
		return out, nil
	}
	if g.received == count {
		g.done = true
		return out, nil
	}
	recovered, ok := g.recover(g.rows)
	if !ok {
		return out, nil
	}
	g.done = true
	return append(out, recovered...), nil
}

func (g *group) recover(a [][]byte) ([][]byte, bool) {
	data := g.data[:g.count]
	missing := make([]int, 0, g.count-g.received)
	for col, b := range data {
		if b == nil {
			missing = append(missing, col)
		}
	}
	rows := make([]gfRow, 0, g.parity)
	for r, b := range g.repair {
		if b == nil {
			continue
		}
		row := gfRow{coeff: make([]byte, len(missing)), val: bytes.Clone(b)}
		for j, col := range missing {
			row.coeff[j] = a[r][col]
		}
		for col, src := range data {
			if src != nil {
				addScaled(row.val, src, a[r][col])
			}
		}
		rows = append(rows, row)
	}
	values, ok := solve(rows, len(missing), g.width)
	if !ok {
		return nil, false
	}
	for i, v := range values {
		n := int(binary.BigEndian.Uint16(v))
		if n == 0 || n > len(v)-PrefixSize || !allZero(v[PrefixSize+n:]) {
			return nil, false
		}
		values[i] = v[PrefixSize : PrefixSize+n : PrefixSize+n]
	}
	g.missing = missing
	return values, true
}
