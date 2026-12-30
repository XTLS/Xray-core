//go:build linux || darwin || freebsd

package internet

import (
	"context"
	"math"
	gonet "net"
	"sync"
	"syscall"

	"golang.org/x/net/ipv4"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const (
	// maxUDPPayload is the largest UDP payload that fits in an IPv4 datagram (65535 - 20 - 8).
	maxUDPPayload = 65507
	// gsoBufCap leaves UDPSize headroom past maxUDPPayload so trailer-appending
	// masks (e.g., aes128gcm) always have spare capacity in-place.
	gsoBufCap = maxUDPPayload + UDPSize
)

var gsoBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, gsoBufCap)
		return &b
	},
}

// oobPacketConn matches *net.UDPConn (and quic-go's OOBCapablePacketConn plus
// SetWriteBuffer) structurally without importing quic-go.
type oobPacketConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(bytes int) error
	SetWriteBuffer(bytes int) error
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *gonet.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *gonet.UDPAddr) (n, oobn int, err error)
}

type batchConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
}

type rawBufferPacketConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(bytes int) error
	SetWriteBuffer(bytes int) error
}

type rawHeaderManagerConn struct {
	*headerManagerConn
	raw rawBufferPacketConn
}

func (c *rawHeaderManagerConn) SyscallConn() (syscall.RawConn, error) {
	return c.raw.SyscallConn()
}

func (c *rawHeaderManagerConn) SetReadBuffer(bytes int) error {
	return c.raw.SetReadBuffer(bytes)
}

func (c *rawHeaderManagerConn) SetWriteBuffer(bytes int) error {
	return c.raw.SetWriteBuffer(bytes)
}

// oobHeaderManagerConn wraps headerManagerConn when the underlying PacketConn
// is a UDP-capable socket, preserving OOB (ECN/PKTINFO), buffer sizing, DF,
// batched reads (ReadBatch/recvmmsg), and Linux UDP_SEGMENT GSO writes.
type oobHeaderManagerConn struct {
	*headerManagerConn
	raw   oobPacketConn
	batch batchConn

	readMu  sync.Mutex
	rawMsgs []ipv4.Message
	rawBufs [][]byte
}

func newHeaderManagerConn(ctx context.Context, conn net.PacketConn, sizes []int, conns []net.PacketConn) net.PacketConn {
	base := newBaseHeaderManagerConn(ctx, conn, sizes, conns)
	if raw, ok := conn.(oobPacketConn); ok {
		var bc batchConn
		if ibc, ok := raw.(batchConn); ok {
			bc = ibc
		} else {
			bc = ipv4.NewPacketConn(raw)
		}
		return &oobHeaderManagerConn{
			headerManagerConn: base,
			raw:               raw,
			batch:             bc,
		}
	}
	if raw, ok := conn.(rawBufferPacketConn); ok {
		return &rawHeaderManagerConn{
			headerManagerConn: base,
			raw:               raw,
		}
	}
	return base
}

func (c *oobHeaderManagerConn) SyscallConn() (syscall.RawConn, error) {
	return c.raw.SyscallConn()
}

func (c *oobHeaderManagerConn) SetReadBuffer(bytes int) error {
	return c.raw.SetReadBuffer(bytes)
}

func (c *oobHeaderManagerConn) SetWriteBuffer(bytes int) error {
	return c.raw.SetWriteBuffer(bytes)
}

func (c *oobHeaderManagerConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *gonet.UDPAddr, err error) {
	wireBuf := b
	var bp *[]byte
	if len(wireBuf) < UDPSize {
		bp = udpMaskBufPool.Get().(*[]byte)
		wireBuf = *bp
		defer udpMaskBufPool.Put(bp)
	}

	for {
		n, oobn, flags, addr, err = c.raw.ReadMsgUDP(wireBuf, oob)
		if err != nil {
			return 0, oobn, flags, addr, err
		}
		decoded, decErr := c.decodeInPlace(wireBuf[:n])
		if decErr != nil {
			errors.LogErrorInner(c.ctx, decErr, "[mask] drop packet from ", addr, " with size ", n)
			continue
		}
		return copy(b, decoded), oobn, flags, addr, nil
	}
}

func (c *oobHeaderManagerConn) WriteMsgUDP(b, oob []byte, addr *gonet.UDPAddr) (n, oobn int, err error) {
	gsoSize, gsoOff, hasGSO := parseUDPSegmentSize(oob)
	if !hasGSO {
		return c.writeSingleMsgUDP(b, oob, addr)
	}

	var oobScratch [256]byte
	if len(b) <= int(gsoSize) {
		cleanOOB := stripUDPSegment(oobScratch[:0], oob)
		wn, _, err := c.writeSingleMsgUDP(b, cleanOOB, addr)
		if err != nil {
			return 0, 0, err
		}
		return wn, len(oob), nil
	}

	return c.writeGSOMsgUDP(b, oob, gsoSize, gsoOff, addr)
}

func (c *oobHeaderManagerConn) writeSingleMsgUDP(b, oob []byte, addr *gonet.UDPAddr) (int, int, error) {
	bp := udpMaskBufPool.Get().(*[]byte)
	wire := *bp
	defer udpMaskBufPool.Put(bp)

	wn, encErr := c.encodeInto(wire, b)
	if encErr != nil {
		errors.LogErrorInner(c.ctx, encErr, "[mask] drop packet to ", addr, " with size ", len(b))
		return 0, 0, nil
	}

	_, oobn, err := c.raw.WriteMsgUDP(wire[:wn], oob, addr)
	if err != nil {
		return 0, oobn, err
	}
	return len(b), oobn, nil
}

func (c *oobHeaderManagerConn) writeGSOMsgUDP(b, oob []byte, gsoSize uint16, gsoOff int, addr *gonet.UDPAddr) (int, int, error) {
	bp := gsoBufPool.Get().(*[]byte)
	gsoBuf := *bp
	defer gsoBufPool.Put(bp)

	segSize := int(gsoSize)
	newGsoSize := 0
	outOff := 0
	canGSO := true

	var segEndsBuf [64]int
	segEnds := segEndsBuf[:0]

	inOff := 0
	for inOff < len(b) {
		end := min(inOff+segSize, len(b))
		segPlain := b[inOff:end]

		if outOff+UDPSize > len(gsoBuf) {
			canGSO = false
			break
		}

		segWireLen, encErr := c.encodeInto(gsoBuf[outOff:], segPlain)
		if encErr != nil {
			errors.LogErrorInner(c.ctx, encErr, "[mask] drop GSO segment to ", addr, " with size ", len(segPlain))
			return 0, 0, nil
		}

		if newGsoSize == 0 {
			newGsoSize = segWireLen
		} else if len(segPlain) == segSize {
			if segWireLen != newGsoSize {
				canGSO = false
			}
		} else {
			if segWireLen > newGsoSize {
				canGSO = false
			}
		}

		outOff += segWireLen
		segEnds = append(segEnds, outOff)
		inOff = end

		if outOff > maxUDPPayload {
			canGSO = false
			break
		}
	}

	if canGSO && newGsoSize > 0 && newGsoSize <= math.MaxUint16 && outOff <= maxUDPPayload {
		var oobScratch [256]byte
		newOOB := rewriteUDPSegmentSize(oobScratch[:0], oob, gsoOff, uint16(newGsoSize))
		if _, _, err := c.raw.WriteMsgUDP(gsoBuf[:outOff], newOOB, addr); err != nil {
			return 0, 0, err
		}
		return len(b), len(oob), nil
	}

	var oobScratch [256]byte
	cleanOOB := stripUDPSegment(oobScratch[:0], oob)

	prev := 0
	for _, end := range segEnds {
		if _, _, err := c.raw.WriteMsgUDP(gsoBuf[prev:end], cleanOOB, addr); err != nil {
			return 0, 0, err
		}
		prev = end
	}

	for inOff < len(b) {
		end := min(inOff+segSize, len(b))
		if _, _, err := c.writeSingleMsgUDP(b[inOff:end], cleanOOB, addr); err != nil {
			return 0, 0, err
		}
		inOff = end
	}

	return len(b), len(oob), nil
}

func (c *oobHeaderManagerConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}

	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.rawMsgs) < len(ms) {
		oldLen := len(c.rawMsgs)
		newMsgs := make([]ipv4.Message, len(ms))
		copy(newMsgs, c.rawMsgs)
		newBufs := make([][]byte, len(ms))
		copy(newBufs, c.rawBufs)
		for i := oldLen; i < len(ms); i++ {
			newBufs[i] = make([]byte, UDPSize)
			newMsgs[i].Buffers = [][]byte{newBufs[i]}
		}
		c.rawMsgs = newMsgs
		c.rawBufs = newBufs
	}

	batch := c.rawMsgs[:len(ms)]
	for {
		for i := range batch {
			batch[i].Buffers[0] = c.rawBufs[i]
			batch[i].OOB = ms[i].OOB
			batch[i].N = 0
			batch[i].NN = 0
			batch[i].Flags = 0
			batch[i].Addr = nil
		}

		n, err := c.batch.ReadBatch(batch, flags)
		if n <= 0 {
			return 0, err
		}

		valid := 0
		for i := range n {
			decoded, decErr := c.decodeInPlace(batch[i].Buffers[0][:batch[i].N])
			if decErr != nil {
				errors.LogErrorInner(c.ctx, decErr, "[mask] drop packet from ", batch[i].Addr, " with size ", batch[i].N)
				continue
			}
			if len(ms[valid].Buffers) > 0 {
				ms[valid].N = copy(ms[valid].Buffers[0], decoded)
			} else {
				ms[valid].N = 0
			}
			ms[valid].Addr = batch[i].Addr
			ms[valid].Flags = batch[i].Flags
			if valid != i && batch[i].NN > 0 {
				ms[valid].NN = copy(ms[valid].OOB, batch[i].OOB[:batch[i].NN])
			} else {
				ms[valid].NN = batch[i].NN
			}
			valid++
		}

		if valid > 0 || err != nil {
			return valid, err
		}
	}
}
