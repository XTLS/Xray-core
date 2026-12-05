package internet

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

const (
	packetSessionCleanupInterval = time.Minute
	packetSessionIdleTimeout     = 2 * time.Minute
)

// PacketSessionOption configures a UDP session listener.
type PacketSessionOption func(*packetSessionListener)

// PacketSessionCounters sets the counters for bytes read and written by UDP sessions.
func PacketSessionCounters(uplink, downlink stats.Counter) PacketSessionOption {
	return func(l *packetSessionListener) {
		l.uplink = uplink
		l.downlink = downlink
	}
}

// ListenPacketSessions dispatches one connection per active UDP source address.
func ListenPacketSessions(ctx context.Context, address net.Address, port net.Port, settings *MemoryStreamConfig, handler ConnHandler, opts ...PacketSessionOption) (Listener, error) {
	hub, err := ListenPacket(ctx, address, port, settings)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	l := &packetSessionListener{
		ctx:        ctx,
		cancel:     cancel,
		hub:        hub,
		local:      net.DestinationFromAddr(hub.Addr()),
		handler:    handler,
		activeConn: make(map[net.Destination]*packetConn),
		done:       make(chan struct{}),
	}
	for _, opt := range opts {
		opt(l)
	}
	go l.run()
	return l, nil
}

type packetSessionListener struct {
	ctx              context.Context
	cancel           context.CancelFunc
	hub              *PacketHub
	local            net.Destination
	handler          ConnHandler
	uplink, downlink stats.Counter

	mu         sync.Mutex
	activeConn map[net.Destination]*packetConn
	done       chan struct{}
	closeErr   error
}

func (l *packetSessionListener) Addr() net.Addr { return l.hub.Addr() }

func (l *packetSessionListener) Close() error {
	l.cancel()
	<-l.done
	return l.closeErr
}

func (l *packetSessionListener) run() {
	ticker := time.NewTicker(packetSessionCleanupInterval)
	defer func() {
		ticker.Stop()
		l.cancel()
		l.mu.Lock()
		for _, conn := range l.activeConn {
			l.closeConn(conn)
		}
		l.mu.Unlock()

		l.closeErr = l.hub.Close()
		for packet := range l.hub.Receive() {
			packet.Payload.Release()
		}
		close(l.done)
	}()

	for l.ctx.Err() == nil {
		select {
		case <-l.ctx.Done():
			return
		case now := <-ticker.C:
			l.clean(now)
		case packet, ok := <-l.hub.Receive():
			if !ok {
				return
			}
			l.handlePacket(packet)
		}
	}
}

func (l *packetSessionListener) handlePacket(packet *udp.Packet) {
	if packet.Target.IsValid() {
		packet.Payload.UDP = &packet.Target
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.ctx.Err() != nil {
		packet.Payload.Release()
		return
	}

	conn := l.activeConn[packet.Source]
	if conn != nil {
		conn.updateActivity()
		_ = conn.writer.WriteMultiBuffer(buf.MultiBuffer{packet.Payload})
		return
	}

	reader, writer := pipe.New(pipe.DiscardOverflow(), pipe.WithSizeLimit(16*1024))
	ctx, cancel := context.WithCancel(l.ctx)
	if packet.Target.IsValid() {
		ctx = ContextWithOriginalDestination(ctx, packet.Target)
	}
	conn = &packetConn{
		listener: l,
		source:   packet.Source,
		remote:   packet.Source.RawNetAddr(),
		local:    l.localAddr(packet.Source),
		reader:   reader,
		writer:   writer,
		ctx:      ctx,
		cancel:   cancel,
	}
	conn.updateActivity()
	l.activeConn[packet.Source] = conn
	_ = writer.WriteMultiBuffer(buf.MultiBuffer{packet.Payload})
	go l.handler(ctx, conn)
}

func (l *packetSessionListener) clean(now time.Time) {
	cutoff := now.Add(-packetSessionIdleTimeout).UnixNano()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, conn := range l.activeConn {
		if conn.lastActivity.Load() < cutoff {
			l.closeConn(conn)
		}
	}
}

// closeConn removes the current session and releases its queued packets. l.mu must be held.
func (l *packetSessionListener) closeConn(conn *packetConn) {
	if l.activeConn[conn.source] != conn {
		return
	}

	delete(l.activeConn, conn.source)
	conn.cancel()
	_ = conn.writer.Close()

	// Wake any blocked reader before taking its lock to release the pending packets.
	conn.reader.Interrupt()
	conn.readMu.Lock()
	conn.pending = buf.ReleaseMulti(conn.pending)
	conn.readMu.Unlock()
}

type packetConn struct {
	listener     *packetSessionListener
	source       net.Destination
	remote       net.Addr
	local        net.Addr
	reader       *pipe.Reader
	writer       *pipe.Writer
	ctx          context.Context
	cancel       context.CancelFunc
	lastActivity atomic.Int64
	readMu       sync.Mutex
	pending      buf.MultiBuffer
}

var (
	_ buf.Reader      = (*packetConn)(nil)
	_ stat.Connection = (*packetConn)(nil)
)

func (c *packetConn) updateActivity() {
	c.lastActivity.Store(time.Now().UnixNano())
}

func (c *packetConn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	mb := c.pending
	c.pending = nil
	if len(mb) == 0 {
		var err error
		mb, err = c.reader.ReadMultiBuffer()
		if err != nil {
			return nil, err
		}
	}
	c.recordRead(mb.Len())
	return mb, nil
}

func (c *packetConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.pending) == 0 {
		var err error
		c.pending, err = c.reader.ReadMultiBuffer()
		if err != nil {
			return 0, err
		}
	}
	var packet *buf.Buffer
	c.pending, packet = buf.SplitFirst(c.pending)
	c.recordRead(packet.Len())
	n := copy(p, packet.Bytes())
	packet.Release()
	return n, nil
}

func (c *packetConn) recordRead(size int32) {
	c.updateActivity()
	if c.listener.uplink != nil {
		c.listener.uplink.Add(int64(size))
	}
}

func (c *packetConn) Write(b []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, io.ErrClosedPipe
	}
	n, err := c.listener.hub.WriteTo(b, c.source)
	if c.listener.downlink != nil {
		c.listener.downlink.Add(int64(n))
	}
	if err == nil {
		c.updateActivity()
	}
	return n, err
}

func (c *packetConn) Close() error {
	c.listener.mu.Lock()
	defer c.listener.mu.Unlock()
	c.listener.closeConn(c)
	return nil
}

func (c *packetConn) RemoteAddr() net.Addr { return c.remote }
func (c *packetConn) LocalAddr() net.Addr  { return c.local }

func (*packetConn) SetDeadline(time.Time) error      { return nil }
func (*packetConn) SetReadDeadline(time.Time) error  { return nil }
func (*packetConn) SetWriteDeadline(time.Time) error { return nil }

func (l *packetSessionListener) localAddr(source net.Destination) net.Addr {
	local := l.local
	if local.Address == net.AnyIP || local.Address == net.AnyIPv6 {
		switch {
		case source.Address.Family().IsIPv4():
			local.Address = net.AnyIP
		case source.Address.Family().IsIPv6():
			local.Address = net.AnyIPv6
		}
	}
	return local.RawNetAddr()
}
