package routing

import (
	"context"
	"errors"

	"github.com/xtls/xray-core/common/net"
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

// Dial opens an application connection through a dispatcher with direct dial support.
// Callers that supply their own endpoints should use DispatchLink.
func Dial(ctx context.Context, dispatcher Dispatcher, dest net.Destination) (net.Conn, error) {
	if dialer, ok := dispatcher.(interface {
		Dial(context.Context, net.Destination) (net.Conn, error)
	}); ok {
		return dialer.Dial(ctx, dest)
	}
	return nil, ErrNativeDialUnsupported
}
