package routing

import (
	"context"
	"io"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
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

// NewUplink connects a new upload pipe to the caller's reply writer.
func NewUplink(ctx context.Context, dispatcher Dispatcher, opts []pipe.Option, reply buf.Writer) (*buf.Link, buf.Writer) {
	r, w := pipe.New(opts...)
	if d, ok := dispatcher.(PipeAccounting); ok {
		return d.WrapPipe(ctx, r, w, reply)
	}
	return &buf.Link{Reader: r, Writer: reply}, w
}

// NewLinkPair creates the application and route ends of a buffered connection.
// The caller owns dispatch timing, early writes, and the lifetime of its endpoints.
func NewLinkPair(ctx context.Context, dispatcher Dispatcher) (*buf.Link, *buf.Link) {
	opts := pipe.OptionsFromContext(ctx)
	download, output := pipe.New(opts...)
	route, upload := NewUplink(ctx, dispatcher, opts, output)
	return &buf.Link{Reader: download, Writer: upload}, route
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

type dialStops struct {
	caller, owner func() bool
}

func (s dialStops) Close() error {
	s.caller()
	s.owner()
	return nil
}

// Dial provides a net.Conn for callers that do not already own a link.
// The connection closes its upload writer and interrupts its reply reader.
// The outbound owns the other ends, including any deferred reply.
func Dial(ctx context.Context, dispatcher Dispatcher, dest net.Destination, owner context.Context) net.Conn {
	if !dest.IsValid() {
		panic("Dispatcher: Invalid destination.")
	}
	link, route := NewLinkPair(ctx, dispatcher)
	reader := cnc.ConnectionOutputMulti(link.Reader)
	if dest.Network != net.Network_TCP {
		reader = cnc.ConnectionOutputMultiUDP(link.Reader)
	}
	var stops io.Closer
	if owner != nil {
		// A deferred reply can outlive DispatchLink. On an ordinary Close,
		// detach both hooks and let the outbound drain the queued upload.
		abort := func() {
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
		}
		stops = dialStops{context.AfterFunc(ctx, abort), context.AfterFunc(owner, abort)}
	}
	go RunLink(ctx, dispatcher, dest, route)
	return cnc.NewConnection(cnc.ConnectionInputMulti(link.Writer), reader, cnc.ConnectionOnClose(stops))
}
