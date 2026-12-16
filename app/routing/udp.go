package routing

import (
	"context"
	goerrors "errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/signal"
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

// UDPDispatcher reuses a single dispatched buf.Link for packet-based UDP sessions
// and delivers responses through a callback.
type UDPDispatcher struct {
	mu         sync.Mutex
	conn       *udpConnEntry
	dispatcher Dispatcher
	callback   UDPResponseCallback
	closed     bool
}

func NewUDPDispatcher(dispatcher Dispatcher, callback UDPResponseCallback) *UDPDispatcher {
	return &UDPDispatcher{
		dispatcher: dispatcher,
		callback:   callback,
	}
}

// Close closes the active dispatched link and prevents new ones from being created.
func (v *UDPDispatcher) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closed = true
	if v.conn != nil {
		v.conn.Close()
		v.conn = nil
	}
	return nil
}

func (v *UDPDispatcher) getLink(ctx context.Context, dest net.Destination) (*udpConnEntry, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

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

	link, err := v.dispatcher.Dispatch(ctx, dest)
	if err != nil {
		cancel()
		return nil, errors.New("failed to dispatch request to ", dest).Base(err)
	}

	entry := &udpConnEntry{
		link:   link,
		cancel: cancel,
	}

	entry.timer = signal.CancelAfterInactivity(ctx, entry.terminate, time.Minute)
	v.conn = entry
	go handleUDPInput(ctx, entry, dest, v.callback)
	return entry, nil
}

func (v *UDPDispatcher) Dispatch(ctx context.Context, destination net.Destination, payload *buf.Buffer) error {
	// TODO: Add user to destString
	errors.LogDebug(ctx, "dispatch request to: ", destination)

	conn, err := v.getLink(ctx, destination)
	if err != nil {
		payload.Release()
		errors.LogInfoInner(ctx, err, "failed to get inbound")
		return err
	}
	if outputStream := conn.link.Writer; outputStream != nil {
		if err := outputStream.WriteMultiBuffer(buf.MultiBuffer{payload}); err != nil {
			errors.LogInfoInner(ctx, err, "failed to write first UDP payload")
			conn.Close()
			return err
		}
	}
	return nil
}

func handleUDPInput(ctx context.Context, conn *udpConnEntry, dest net.Destination, callback UDPResponseCallback) {
	defer conn.Close()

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
		for _, b := range mb {
			if b.UDP != nil {
				dest = *b.UDP
			}
			callback(ctx, &udp.Packet{
				Payload: b,
				Source:  dest,
			})
		}
	}
}
