package noise

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
)

const asciiLetters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

// maxTrackedAddrs caps the per-connection address table so a long running
// socket can't grow its bookkeeping without bound.
const maxTrackedAddrs = 4096

// foreverDeadline keeps an address in "once per address" mode (resetMax <= 0).
const foreverDeadline = 100 * 365 * 24 * time.Hour

// trackedAddr remembers the insertion order of the tracked addresses, so
// dropping the oldest one never has to scan the whole map.
type trackedAddr struct {
	addr string
}

type noiseConn struct {
	net.PacketConn
	config  *Config
	script  *scriptEngine
	noise   []scriptPacket
	m       map[string]time.Time
	mu      sync.Mutex
	counter atomic.Uint32
	server  bool

	ring []trackedAddr
	head int
}

func NewConnClient(c *Config, raw net.PacketConn) (net.PacketConn, error) {
	return newConn(c, raw, false)
}

func NewConnServer(c *Config, raw net.PacketConn) (net.PacketConn, error) {
	return newConn(c, raw, true)
}

func newConn(c *Config, raw net.PacketConn, server bool) (net.PacketConn, error) {
	conn := &noiseConn{
		PacketConn: raw,
		config:     c,
		m:          make(map[string]time.Time),
		server:     server,
	}
	if c.Script != "" {
		engine, err := c.engine()
		if err != nil {
			return nil, errors.New("failed to initialize the noise script ", c.Script).Base(err)
		}
		conn.script = engine
	}
	return conn, nil
}

func (c *noiseConn) buildPacket(item *Item) []byte {
	if len(item.Segments) == 0 {
		if item.RandMax > 0 {
			buf := make([]byte, crypto.RandBetween(item.RandMin, item.RandMax))
			crypto.RandBytesBetween(buf, byte(item.RandRangeMin), byte(item.RandRangeMax))
			return buf
		}
		return item.Packet
	}
	var out []byte
	for _, seg := range item.Segments {
		out = append(out, c.buildSegment(seg)...)
	}
	return out
}

func (c *noiseConn) buildSegment(seg *Segment) []byte {
	switch seg.Kind {
	case Segment_BYTES:
		return seg.Bytes
	case Segment_TIMESTAMP:
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(time.Now().Unix()))
		return b
	case Segment_COUNTER:
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, c.counter.Add(1))
		return b
	case Segment_NONCE:
		b := make([]byte, 8)
		common.Must2(rand.Read(b))
		return b
	default:
		size := crypto.RandBetween(seg.MinSize, seg.MaxSize+1)
		if size <= 0 {
			return nil
		}
		buf := make([]byte, size)
		switch seg.Kind {
		case Segment_RANDOM_ASCII:
			common.Must2(rand.Read(buf))
			for i := range buf {
				buf[i] = asciiLetters[int(buf[i])%len(asciiLetters)]
			}
		case Segment_RANDOM_DIGIT:
			common.Must2(rand.Read(buf))
			for i := range buf {
				buf[i] = '0' + buf[i]%10
			}
		default:
			common.Must2(rand.Read(buf))
		}
		return buf
	}
}

// shouldNoise reports whether the first packet sent to addr must be preceded by
// noise. A server stays silent unless applyOnServer is set; an address is
// noised again only once its reset window expired.
func (c *noiseConn) shouldNoise(addr string, now time.Time) bool {
	if c.server && !c.config.ApplyOnServer {
		return false
	}
	deadline, ok := c.m[addr]
	if !ok {
		return true
	}
	return now.After(deadline)
}

// mark starts the reset window of addr.
func (c *noiseConn) mark(addr string, now time.Time) {
	min, max := c.config.ResetMin, c.config.ResetMax
	if max < min {
		max = min
	}
	deadline := now.Add(foreverDeadline)
	if max > 0 {
		deadline = now.Add(time.Duration(crypto.RandBetween(min, max)) * time.Second)
	}
	if _, ok := c.m[addr]; ok {
		c.m[addr] = deadline
		return
	}
	if len(c.ring) < maxTrackedAddrs {
		c.ring = append(c.ring, trackedAddr{addr: addr})
	} else {
		delete(c.m, c.ring[c.head].addr)
		c.ring[c.head] = trackedAddr{addr: addr}
		c.head = (c.head + 1) % maxTrackedAddrs
	}
	c.m[addr] = deadline
}

func (c *noiseConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	// A silent server and a mask without rules have nothing to do.
	if (c.server && !c.config.ApplyOnServer) || (len(c.config.Items) == 0 && c.script == nil) {
		return c.PacketConn.WriteTo(p, addr)
	}

	key := addr.String()
	now := time.Now()

	c.mu.Lock()
	if c.shouldNoise(key, now) {
		c.sendNoise(addr)
	}
	c.mark(key, now)
	c.mu.Unlock()

	return c.PacketConn.WriteTo(p, addr)
}

func (c *noiseConn) sendNoise(addr net.Addr) {
	if c.script != nil {
		packets, err := c.script.packets(addr.String(), c.noise[:0])
		if err != nil {
			errors.LogWarningInner(context.Background(), err, "noise script produced no packets")
			return
		}
		c.noise = packets
		for _, packet := range packets {
			_, _ = c.PacketConn.WriteTo(packet.packet, addr)
			if packet.delay > 0 {
				time.Sleep(packet.delay)
			}
		}
		return
	}
	for _, item := range c.config.Items {
		pkt := c.buildPacket(item)
		if len(pkt) == 0 {
			continue
		}
		_, _ = c.PacketConn.WriteTo(pkt, addr)
		d := time.Duration(crypto.RandBetween(item.DelayMin, item.DelayMax)) * time.Millisecond
		if d > 0 {
			time.Sleep(d)
		}
	}
}

func (c *noiseConn) Close() error {
	return c.PacketConn.Close()
}

func (c *noiseConn) LocalAddr() net.Addr {
	return c.PacketConn.LocalAddr()
}

func (c *noiseConn) SetDeadline(t time.Time) error {
	return c.PacketConn.SetDeadline(t)
}

func (c *noiseConn) SetReadDeadline(t time.Time) error {
	return c.PacketConn.SetReadDeadline(t)
}

func (c *noiseConn) SetWriteDeadline(t time.Time) error {
	return c.PacketConn.SetWriteDeadline(t)
}
