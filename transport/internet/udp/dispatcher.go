package udp

import (
	"context"
	"io"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

type ResponseCallback func(ctx context.Context, packet *udp.Packet)

type connEntry struct {
	*buf.Inbox
	ctx    context.Context
	cancel context.CancelFunc
	local  net.Conn
	output buf.Writer
}

type Dispatcher struct {
	sync.Mutex
	replyMu       sync.Mutex
	conn          *connEntry
	dispatcher    routing.Dispatcher
	dial          func(context.Context, net.Destination) (net.Conn, error)
	callback      ResponseCallback
	callClose     func()
	idle          time.Duration
	queuedReplies bool
	closed        bool
}

func NewDispatcher(dispatcher routing.Dispatcher, callback ResponseCallback) *Dispatcher {
	return &Dispatcher{dispatcher: dispatcher, callback: callback, idle: time.Minute}
}

// NewLocalDispatcher sends directly to the socket returned by dial.
func NewLocalDispatcher(dial func(context.Context, net.Destination) (net.Conn, error), callback ResponseCallback) *Dispatcher {
	return &Dispatcher{dial: dial, callback: callback, idle: time.Minute}
}

// NewSessionDispatcher uses the caller's logical session lifetime.
func NewSessionDispatcher(dispatcher routing.Dispatcher, callback ResponseCallback, finished func()) *Dispatcher {
	return &Dispatcher{dispatcher: dispatcher, callback: callback, callClose: finished}
}

func (v *Dispatcher) RemoveRay() {
	v.Lock()
	defer v.Unlock()
	v.closed = true
	if v.conn != nil {
		v.conn.cancel()
		v.conn = nil
	}
}

func (v *Dispatcher) Dispatch(ctx context.Context, dest net.Destination, payload *buf.Buffer) {
	v.Lock()
	if v.closed {
		v.Unlock()
		payload.Release()
		return
	}
	if current := v.conn; current != nil && (v.callClose != nil || current.ctx.Err() == nil) {
		v.Unlock()
		current.send(payload)
		return
	}

	if v.dispatcher != nil {
		// A physical peer can feed several routes. The dispatcher mutates the
		// last outbound slot and the sniffed content in place.
		if previous := session.OutboundsFromContext(ctx); len(previous) != 0 {
			outbounds := slices.Clone(previous)
			last := *outbounds[len(outbounds)-1]
			outbounds[len(outbounds)-1] = &last
			ctx = session.ContextWithOutbounds(ctx, outbounds)
		}
		if previous := session.ContentFromContext(ctx); previous != nil {
			content := *previous
			content.Attributes = maps.Clone(content.Attributes)
			ctx = session.ContextWithContent(ctx, &content)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	entry := &connEntry{ctx: ctx, cancel: cancel}
	if v.dial != nil {
		socket, err := v.dial(ctx, dest)
		if err != nil {
			v.Unlock()
			cancel()
			payload.Release()
			errors.LogInfoInner(ctx, err, "failed to open UDP socket")
			return
		}
		entry.local = socket
		entry.output = buf.NewWriter(socket)
	} else {
		entry.Inbox = buf.NewInbox(ctx, policy.BufferPolicyFromContext(ctx).PerConnection)
		entry.send(payload)
	}
	v.conn = entry
	v.Unlock()

	var timer *signal.ActivityTimer
	if v.idle != 0 {
		timer = signal.CancelAfterInactivity(ctx, cancel, v.idle)
	}
	context.AfterFunc(ctx, func() {
		if entry.local != nil {
			entry.local.Close()
		}
		if timer != nil {
			timer.SetTimeout(0)
		}
		if v.callClose != nil {
			v.callClose()
		}
	})
	if entry.local != nil {
		entry.send(payload)
	}

	replies := replyWriter{cancel: cancel}
	if v.queuedReplies {
		replies.drain = &v.replyMu
	}
	replies.write = func(packets buf.MultiBuffer) error {
		v.replyMu.Lock()
		defer v.replyMu.Unlock()
		if ctx.Err() != nil {
			buf.ReleaseMulti(packets)
			return io.ErrClosedPipe
		}
		if timer != nil {
			timer.Update()
		}
		for _, packet := range packets {
			if packet.UDP != nil {
				dest = *packet.UDP
			}
			v.callback(ctx, &udp.Packet{Payload: packet, Source: dest})
		}
		return nil
	}
	go func() {
		if entry.local != nil {
			defer cancel()
			_ = buf.Copy(buf.NewPacketReader(entry.local), replies)
			return
		}
		var writer buf.Writer = replies
		if !v.queuedReplies {
			writer = physicalReplyWriter{replies}
		}
		if err := v.dispatcher.DispatchLink(ctx, dest, &transport.Link{Reader: entry, Writer: writer}); err != nil {
			cancel()
		}
	}()
}

func (c *connEntry) send(packet *buf.Buffer) {
	if c.output == nil {
		_ = c.Inbox.WriteMultiBuffer(buf.MultiBuffer{packet})
	} else if err := c.output.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
		c.cancel()
	}
}

type replyWriter struct {
	write  func(buf.MultiBuffer) error
	cancel context.CancelFunc
	drain  *sync.Mutex
}

func (w replyWriter) WriteMultiBuffer(packets buf.MultiBuffer) error { return w.write(packets) }

func (w replyWriter) Close() error {
	// Finish an active callback before closing the application's packet queue.
	if w.drain != nil {
		w.drain.Lock()
		defer w.drain.Unlock()
	}
	w.cancel()
	return nil
}

func (w replyWriter) Interrupt() { w.cancel() }

type physicalReplyWriter struct{ replyWriter }

func (w physicalReplyWriter) MuxReplyDestination() (buf.Writer, func(buf.Writer) buf.Writer) {
	return w.replyWriter, nil
}

type dispatcherConn struct {
	sync.Mutex
	dispatcher *Dispatcher
	cache      chan *udp.Packet
	closed     bool
	ctx        context.Context
}

func DialDispatcher(ctx context.Context, dispatcher routing.Dispatcher) (net.PacketConn, error) {
	c := &dispatcherConn{
		cache: make(chan *udp.Packet, 16),
		ctx:   ctx,
	}

	d := &Dispatcher{
		dispatcher:    dispatcher,
		callback:      c.callback,
		callClose:     func() { _ = c.Close() },
		idle:          time.Minute,
		queuedReplies: true,
	}
	c.dispatcher = d
	return c, nil
}

func (c *dispatcherConn) callback(ctx context.Context, packet *udp.Packet) {
	c.Lock()
	defer c.Unlock()
	if !c.closed {
		select {
		case c.cache <- packet:
			return
		default:
		}
	}
	packet.Payload.Release()
}

func (c *dispatcherConn) ReadFrom(p []byte) (int, net.Addr, error) {
	packet, ok := <-c.cache
	if !ok {
		return 0, nil, io.EOF
	}
	defer packet.Payload.Release()
	return copy(p, packet.Payload.Bytes()), &net.UDPAddr{
		IP:   packet.Source.Address.IP(),
		Port: int(packet.Source.Port),
	}, nil
}

func (c *dispatcherConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	buffer := buf.New()
	raw := buffer.Extend(buf.Size)
	n := copy(raw, p)
	buffer.Resize(0, int32(n))

	destination := net.DestinationFromAddr(addr)
	buffer.UDP = &destination
	c.dispatcher.Dispatch(c.ctx, destination, buffer)
	return n, nil
}

func (c *dispatcherConn) Close() error {
	c.dispatcher.RemoveRay()
	c.Lock()
	defer c.Unlock()
	if !c.closed {
		c.closed = true
		close(c.cache)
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
