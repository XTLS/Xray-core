package routing

import (
	"context"
	"errors"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/features"
	"github.com/xtls/xray-core/transport"
)

// Dispatcher is a feature that dispatches inbound requests to outbound handlers based on rules.
// Dispatcher is required to be registered in a Xray instance to make Xray function properly.
//
// xray:api:stable
type Dispatcher interface {
	features.Feature

	DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error
}

// DispatcherType returns the type of Dispatcher interface. Can be used to implement common.HasType.
//
// xray:api:stable
func DispatcherType() interface{} {
	return (*Dispatcher)(nil)
}

// ErrNativeDialUnsupported reports that a handler needs its link-based execution.
// Return it before acquiring a connection or sending any data.
var ErrNativeDialUnsupported = errors.New("native dial is unsupported for this outbound")

// Dial opens an application connection through the dispatcher. Older dispatcher
// implementations may still expose Dispatch while they adopt the dial method.
func Dial(ctx context.Context, dispatcher Dispatcher, dest net.Destination) (net.Conn, error) {
	if dialer, ok := dispatcher.(interface {
		Dial(context.Context, net.Destination) (net.Conn, error)
	}); ok {
		return dialer.Dial(ctx, dest)
	}
	if legacy, ok := dispatcher.(interface {
		Dispatch(context.Context, net.Destination) (*transport.Link, error)
	}); ok {
		link, err := legacy.Dispatch(ctx, dest)
		if err != nil {
			return nil, err
		}
		return BufferedConn(link, dest.Network), nil
	}
	return nil, ErrNativeDialUnsupported
}

// BufferedConn exposes an existing buffered dispatch link to an application.
func BufferedConn(link *transport.Link, network net.Network) net.Conn {
	output := cnc.ConnectionOutputMulti(link.Reader)
	if network != net.Network_TCP {
		output = cnc.ConnectionOutputMultiUDP(link.Reader)
	}
	return cnc.NewConnection(cnc.ConnectionInputMulti(link.Writer), output)
}
