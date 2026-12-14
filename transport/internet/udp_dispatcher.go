package internet

import (
	"context"
	goerrors "errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/signal/done"
)

type UDPResponseCallback func(ctx context.Context, packet *udp.Packet)

type udpConnEntry struct {
	link   *buf.Link
	timer  *signal.ActivityTimer
	cancel context.CancelFunc
	closed atomic.Bool
}

func (c *udpConnEntry) Close() error {
	c.timer.SetTimeout(0)
	return nil
}

func (c *udpConnEntry) terminate() {
	if c.closed.Swap(true) {
		panic("terminate called more than once")
	}
	c.cancel()
	common.Interrupt(c.link.Reader)
	common.Interrupt(c.link.Writer)
}

type UDPDispatcher struct {
	sync.RWMutex
	conn       *udpConnEntry
	dispatcher routing.Dispatcher
	local      bool
	callback   UDPResponseCallback
	callClose  func() error
	closed     bool
}

func NewUDPDispatcher(dispatcher routing.Dispatcher, callback UDPResponseCallback) *UDPDispatcher {
	return &UDPDispatcher{
		dispatcher: dispatcher,
		callback:   callback,
	}
}

// NewLocalUDPDispatcher uses a system socket and bypasses Xray routing.
func NewLocalUDPDispatcher(callback UDPResponseCallback) *UDPDispatcher {
	return &UDPDispatcher{local: true, callback: callback}
}

func (v *UDPDispatcher) RemoveRay() {
	v.Lock()
	defer v.Unlock()
	v.closed = true
	if v.conn != nil {
		v.conn.Close()
		v.conn = nil
	}
}

func (v *UDPDispatcher) getInboundRay(ctx context.Context, dest net.Destination) (*udpConnEntry, error) {
	v.Lock()
	defer v.Unlock()

	if v.closed {
		return nil, errors.New("dispatcher is closed")
	}

	if v.conn != nil {
		if v.conn.closed.Load() {
			v.conn = nil
		} else {
			return v.conn, nil
		}
	}

	errors.LogInfo(ctx, "establishing new connection for ", dest)

	ctx, cancel := context.WithCancel(ctx)

	var link, route *buf.Link
	if v.local {
		conn, err := DialSystem(ctx, dest, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		link = &buf.Link{
			Reader: &struct {
				buf.Reader
				io.Closer
			}{buf.NewPacketReader(conn), conn},
			Writer: buf.NewWriter(conn),
		}
	} else {
		link, route = routing.NewLinkPair(ctx, v.dispatcher)
	}

	entry := &udpConnEntry{
		link:   link,
		cancel: cancel,
	}

	entry.timer = signal.CancelAfterInactivity(ctx, entry.terminate, time.Minute)
	v.conn = entry
	context.AfterFunc(ctx, func() { entry.Close() })
	if route != nil {
		go routing.RunLink(ctx, v.dispatcher, dest, route)
	}
	go handleUDPInput(ctx, entry, dest, v.callback, v.callClose)
	return entry, nil
}

func (v *UDPDispatcher) Dispatch(ctx context.Context, destination net.Destination, payload *buf.Buffer) {
	if err := v.dispatch(ctx, destination, payload); err != nil {
		errors.LogInfoInner(ctx, err, "failed to dispatch UDP payload")
	}
}

func (v *UDPDispatcher) dispatch(ctx context.Context, destination net.Destination, payload *buf.Buffer) error {
	errors.LogDebug(ctx, "dispatch request to: ", destination)

	conn, err := v.getInboundRay(ctx, destination)
	if err != nil {
		payload.Release()
		return err
	}
	err = conn.link.Writer.WriteMultiBuffer(buf.MultiBuffer{payload})
	// A routed reply can remain in flight after the outbound stops reading.
	// Let its reader drain to EOF. A failed local socket write retires the socket.
	if err != nil && v.local {
		conn.Close()
	}
	return err
}

func handleUDPInput(ctx context.Context, conn *udpConnEntry, dest net.Destination, callback UDPResponseCallback, callClose func() error) {
	defer func() {
		conn.Close()
		if callClose != nil {
			callClose()
		}
	}()

	input := conn.link.Reader
	timer := conn.timer

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		mb, err := input.ReadMultiBuffer()
		if err != nil {
			if conn.closed.Load() {
				errors.LogDebugInner(ctx, err, "UDP input closed locally")
			} else if !goerrors.Is(err, io.EOF) {
				errors.LogInfoInner(ctx, err, "failed to handle UDP input")
			}
			return
		}
		timer.Update()
		for i, b := range mb {
			if ctx.Err() != nil {
				buf.ReleaseMulti(mb[i:])
				return
			}
			source := dest
			if b.UDP != nil {
				source = *b.UDP
			}
			callback(ctx, &udp.Packet{
				Payload: b,
				Source:  source,
			})
		}
	}
}

type udpDispatcherConn struct {
	dispatcher *UDPDispatcher
	cache      chan *udp.Packet
	done       *done.Instance
	ctx        context.Context
	cancel     context.CancelFunc
	cacheMu    sync.Mutex
}

func DialUDPDispatcher(ctx context.Context, dispatcher routing.Dispatcher, owner context.Context) (net.PacketConn, error) {
	ctx, cancel := xctx.ContextWithParents(ctx, owner)
	c := &udpDispatcherConn{
		cache:  make(chan *udp.Packet, 16),
		done:   done.New(),
		ctx:    ctx,
		cancel: cancel,
	}

	d := &UDPDispatcher{
		dispatcher: dispatcher,
		callback:   c.callback,
		callClose:  c.Close,
	}
	c.dispatcher = d
	context.AfterFunc(ctx, func() { c.Close() })
	return c, nil
}

func (c *udpDispatcherConn) callback(ctx context.Context, packet *udp.Packet) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.done.Done() {
		packet.Payload.Release()
		return
	}
	select {
	case c.cache <- packet:
	default:
		packet.Payload.Release()
		return
	}
}

func (c *udpDispatcherConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var packet *udp.Packet
s:
	select {
	case <-c.done.Wait():
		select {
		case packet = <-c.cache:
			break s
		default:
			return 0, nil, io.EOF
		}
	case packet = <-c.cache:
	}
	defer packet.Payload.Release()
	return copy(p, packet.Payload.Bytes()), &net.UDPAddr{
		IP:   packet.Source.Address.IP(),
		Port: int(packet.Source.Port),
	}, nil
}

func (c *udpDispatcherConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.ctx.Err() != nil {
		return 0, io.ErrClosedPipe
	}
	buffer := buf.New()
	raw := buffer.Extend(buf.Size)
	n := copy(raw, p)
	buffer.Resize(0, int32(n))

	destination := net.DestinationFromAddr(addr)
	buffer.UDP = &destination
	if err := c.dispatcher.dispatch(c.ctx, destination, buffer); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *udpDispatcherConn) Close() error {
	c.cacheMu.Lock()
	if c.done.Done() {
		c.cacheMu.Unlock()
		return nil
	}
	c.done.Close()
	c.cacheMu.Unlock()
	c.cancel()
	c.dispatcher.RemoveRay()
	return nil
}

func (c *udpDispatcherConn) LocalAddr() net.Addr {
	return &net.UDPAddr{
		IP:   []byte{0, 0, 0, 0},
		Port: 0,
	}
}

func (c *udpDispatcherConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *udpDispatcherConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *udpDispatcherConn) SetWriteDeadline(t time.Time) error {
	return nil
}
