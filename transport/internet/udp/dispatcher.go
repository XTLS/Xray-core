package udp

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
)

type ResponseCallback func(ctx context.Context, packet *udp.Packet)

type connEntry struct {
	owner   *Dispatcher
	dest    net.Destination
	timer   *signal.ActivityTimer
	ctx     context.Context
	cancel  context.CancelFunc
	output  buf.Writer
	closing atomic.Bool
	*pipe.Writer
}

type Dispatcher struct {
	sync.Mutex
	replyMu    sync.Mutex
	conn       *connEntry
	dispatcher routing.Dispatcher
	callback   ResponseCallback
	closed     atomic.Bool
}

func NewDispatcher(dispatcher routing.Dispatcher, callback ResponseCallback) *Dispatcher {
	return &Dispatcher{dispatcher: dispatcher, callback: callback}
}

func (v *Dispatcher) RemoveRay() {
	v.Lock()
	defer v.Unlock()
	v.closed.Store(true)
	if v.conn != nil {
		v.conn.timer.SetTimeout(0)
		v.conn = nil
	}
}

func (v *Dispatcher) Dispatch(ctx context.Context, dest net.Destination, payload *buf.Buffer) {
	v.Lock()
	if v.closed.Load() || ctx.Err() != nil {
		v.Unlock()
		payload.Release()
		return
	}
	if current := v.conn; current != nil && !current.closing.Load() && current.ctx.Err() == nil {
		v.Unlock()
		if err := sendPacket(current.output, payload); err != nil {
			// A deferred reply can still be in flight after upload interruption.
			current.closing.Store(true)
		}
		return
	}

	// A replacement route must not share mutable target or sniffing state
	// with a previous route that is still draining replies.
	if len(session.OutboundsFromContext(ctx)) == 1 {
		if content := session.ContentFromContext(ctx); content == nil || content.Attributes == nil {
			ctx = session.SubContextFromMuxInbound(ctx)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	opts := pipe.OptionsFromContext(ctx)
	replies, output := pipe.New(opts...)
	entry := &connEntry{owner: v, dest: dest, ctx: ctx, cancel: cancel, Writer: output}
	route, upload := routing.NewUplink(ctx, v.dispatcher, opts, entry)
	input := route.Reader
	entry.output = upload
	if err := sendPacket(upload, payload); err != nil {
		v.Unlock()
		cancel()
		common.Interrupt(input)
		replies.Interrupt()
		return
	}
	entry.timer = signal.CancelAfterInactivity(ctx, func() {
		cancel()
		common.Interrupt(input)
		replies.Interrupt()
	}, time.Minute)
	v.conn = entry
	v.Unlock()

	context.AfterFunc(ctx, func() { entry.timer.SetTimeout(0) })
	// A slow client callback must not block the shared multiplex reader.
	go func() {
		defer cancel()
		for {
			mb, err := replies.ReadMultiBuffer()
			if len(mb) > 0 && entry.deliver(mb) != nil {
				return
			}
			if err != nil {
				return
			}
		}
	}()
	go dispatchUDP(ctx, v.dispatcher, dest, route, cancel)
}

func sendPacket(w buf.Writer, b *buf.Buffer) error {
	if b.IsEmpty() {
		b.Release()
		return nil
	}
	return w.WriteMultiBuffer(buf.MultiBuffer{b})
}

func dispatchUDP(ctx context.Context, dispatcher routing.Dispatcher, dest net.Destination, link *buf.Link, cancel context.CancelFunc) {
	if ctx.Err() != nil {
		return
	}
	if err := dispatcher.DispatchLink(ctx, dest, link); err != nil {
		errors.LogInfoInner(ctx, err, "failed to dispatch UDP request")
		cancel()
	}
}

func (c *connEntry) deliver(packets buf.MultiBuffer) error {
	c.owner.replyMu.Lock()
	defer c.owner.replyMu.Unlock()
	// A draining route may already have been replaced when RemoveRay runs.
	if c.owner.closed.Load() || c.ctx.Err() != nil {
		buf.ReleaseMulti(packets)
		return io.ErrClosedPipe
	}
	c.timer.Update()
	for _, packet := range packets {
		source := c.dest
		if packet.UDP != nil {
			source = *packet.UDP
		}
		c.owner.callback(c.ctx, &udp.Packet{Payload: packet, Source: source})
	}
	return nil
}

func (c *connEntry) Close() error {
	// Stop admitting requests while the reader drains already accepted replies.
	c.closing.Store(true)
	return c.Writer.Close()
}

func (c *connEntry) Interrupt() { c.cancel() }

// DialUDP has a nonblocking receive queue, so the route can write directly
// to the PacketConn without a callback, second pipe or reply goroutine.
type dispatcherConn struct {
	mu         sync.Mutex
	dispatcher routing.Dispatcher
	ctx        context.Context
	cancel     context.CancelFunc
	timer      *signal.ActivityTimer
	dest       net.Destination
	upload     buf.Writer
	cache      chan *buf.Buffer
	closed     bool
}

func DialDispatcher(ctx context.Context, dispatcher routing.Dispatcher) (net.PacketConn, error) {
	ctx, cancel := context.WithCancel(ctx)
	return NewPacketConn(ctx, cancel, dispatcher), nil
}

// NewPacketConn takes ownership of the supplied per-connection cancellation.
func NewPacketConn(ctx context.Context, cancel context.CancelFunc, dispatcher routing.Dispatcher) net.PacketConn {
	c := &dispatcherConn{ctx: ctx, cancel: cancel, dispatcher: dispatcher, cache: make(chan *buf.Buffer, 16)}
	context.AfterFunc(ctx, func() { c.Close() })
	return c
}

func (c *dispatcherConn) WriteMultiBuffer(packets buf.MultiBuffer) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx.Err() != nil {
		buf.ReleaseMulti(packets)
		return io.ErrClosedPipe
	}
	c.timer.Update()
	for _, packet := range packets {
		select {
		case c.cache <- packet:
		default:
			packet.Release()
		}
	}
	return nil
}

func (c *dispatcherConn) ReadFrom(p []byte) (int, net.Addr, error) {
	packet, ok := <-c.cache
	if !ok {
		return 0, nil, io.EOF
	}
	defer packet.Release()
	source := c.dest
	if packet.UDP != nil {
		source = *packet.UDP
	}
	return copy(p, packet.Bytes()), &net.UDPAddr{IP: source.Address.IP(), Port: int(source.Port)}, nil
}

func (c *dispatcherConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	buffer := buf.New()
	n := copy(buffer.Extend(buf.Size), p)
	buffer.Resize(0, int32(n))
	destination := net.DestinationFromAddr(addr)
	buffer.UDP = &destination

	c.mu.Lock()
	if c.closed || c.ctx.Err() != nil {
		c.mu.Unlock()
		buffer.Release()
		return 0, io.ErrClosedPipe
	}
	if c.upload == nil {
		route, upload := routing.NewUplink(c.ctx, c.dispatcher, pipe.OptionsFromContext(c.ctx), c)
		input := route.Reader
		if err := sendPacket(upload, buffer); err != nil {
			c.mu.Unlock()
			common.Interrupt(input)
			return 0, err
		}
		c.dest, c.upload = destination, upload
		c.timer = signal.CancelAfterInactivity(c.ctx, func() {
			c.cancel()
			common.Interrupt(input)
		}, time.Minute)
		go dispatchUDP(c.ctx, c.dispatcher, destination, route, c.cancel)
		c.mu.Unlock()
		return n, nil
	}
	upload := c.upload
	c.mu.Unlock()
	if err := sendPacket(upload, buffer); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *dispatcherConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.cache)
	c.mu.Unlock()
	c.cancel()
	if c.timer != nil {
		c.timer.SetTimeout(0)
	}
	return nil
}

func (c *dispatcherConn) LocalAddr() net.Addr {
	return &net.UDPAddr{
		IP:   []byte{0, 0, 0, 0},
		Port: 0,
	}
}

func (c *dispatcherConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *dispatcherConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *dispatcherConn) SetWriteDeadline(t time.Time) error {
	return nil
}
