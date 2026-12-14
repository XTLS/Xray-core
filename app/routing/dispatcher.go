package routing

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/pipe"
)

// Dispatcher dispatches inbound requests to outbound handlers based on rules.
//
// xray:api:stable
type Dispatcher interface {
	// DispatchLink routes the caller-provided endpoints. A reply can outlive the call.
	DispatchLink(ctx context.Context, dest net.Destination, link *buf.Link) error
}

// PipeAccounting binds both directions before the caller can submit data.
// Wrappers around a counting dispatcher must forward it for early writes.
type PipeAccounting interface {
	WrapPipe(context.Context, *pipe.Reader, *pipe.Writer, buf.Writer) (*buf.Link, buf.Writer)
}

// NewLinkPair creates the application and route ends of a buffered connection.
// The caller owns dispatch timing, early writes, and the lifetime of its endpoints.
func NewLinkPair(ctx context.Context, dispatcher Dispatcher) (*buf.Link, *buf.Link) {
	opts := pipe.OptionsFromContext(ctx)
	download, output := pipe.New(opts...)
	input, upload := pipe.New(opts...)
	if d, ok := dispatcher.(PipeAccounting); ok {
		route, writer := d.WrapPipe(ctx, input, upload, output)
		return &buf.Link{Reader: download, Writer: writer}, route
	}
	return &buf.Link{Reader: download, Writer: upload}, &buf.Link{Reader: input, Writer: output}
}

// RunLink routes the prepared end of a buffered pair. On failure wake both
// sides, even if the dispatcher has replaced the reader or writer. On success
// the outbound owns completion and may still have a pending reply.
func RunLink(ctx context.Context, dispatcher Dispatcher, dest net.Destination, route *buf.Link) {
	input, output := route.Reader, route.Writer
	if err := dispatcher.DispatchLink(ctx, dest, route); err != nil {
		common.Interrupt(input)
		common.Interrupt(output)
	}
}

type dialClose func()

func (close dialClose) Close() error {
	close()
	return nil
}

// Dial provides a net.Conn for callers that do not already own a link.
// The connection closes its upload writer and interrupts its reply reader.
// The outbound owns the other ends, including any deferred reply.
func Dial(ctx context.Context, dispatcher Dispatcher, dest net.Destination, owner context.Context) net.Conn {
	if !dest.IsValid() {
		panic("Dispatcher: Invalid destination.")
	}
	var cancel context.CancelFunc
	if owner != nil {
		ctx, cancel = xctx.ContextWithParents(ctx, owner)
	}
	link, route := NewLinkPair(ctx, dispatcher)
	reader := cnc.ConnectionOutputMulti(link.Reader)
	if dest.Network != net.Network_TCP {
		reader = cnc.ConnectionOutputMultiUDP(link.Reader)
	}
	var onClose io.Closer
	dispatch := func() { RunLink(ctx, dispatcher, dest, route) }
	if cancel != nil {
		stop := context.AfterFunc(ctx, func() {
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
		})
		// Ordinary Close lets accepted upload drain. A reply can outlive
		// DispatchLink, so release the owner binding after both sides finish.
		var halfDone atomic.Bool
		finish := func() {
			if halfDone.Swap(true) {
				stop()
				cancel()
			}
		}
		onClose = dialClose(sync.OnceFunc(finish))
		go func() {
			defer finish()
			dispatch()
		}()
	} else {
		go dispatch()
	}
	return cnc.NewConnection(cnc.ConnectionInputMulti(link.Writer), reader, cnc.ConnectionOnClose(onClose))
}
