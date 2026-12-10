package outbound

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport"
)

// Handler is the interface for handlers that process outbound connections.
//
// xray:api:stable
type Handler interface {
	common.Runnable
	Tag() string
	Dispatch(ctx context.Context, link *transport.Link)
	SenderSettings() *serial.TypedMessage
	ProxySettings() *serial.TypedMessage
}

type HandlerSelector interface {
	Select([]string) []string
}

// HandlerCollection exposes the handler operations used by reverse proxies.
type HandlerCollection interface {
	HandlerLookup
	HandlerRegistry
	ListHandlers(context.Context) []Handler
}

// HandlerLookup finds an outbound handler by tag.
type HandlerLookup interface {
	GetHandler(tag string) Handler
}

// HandlerRegistry installs and removes handlers.
type HandlerRegistry interface {
	AddHandler(context.Context, Handler) error
	RemoveHandler(context.Context, string) error
}
