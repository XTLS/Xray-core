package outbound

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

// Handler is the interface for handlers that process outbound connections.
//
// xray:api:stable
type Handler interface {
	common.Runnable
	Tag() string
	Dispatch(ctx context.Context, link *buf.Link)
	SenderSettings() interface{}
	ProxySettings() interface{}
}

// Manager selects, looks up, and manages outbound handlers.
type Manager interface {
	Select(selectors []string) []string
	GetHandler(tag string) Handler
	GetDefaultHandler() Handler
	ListHandlers(context.Context) []Handler
	AddHandler(context.Context, Handler) error
	RemoveHandler(context.Context, string) error
}

// IsVirtual reports whether a handler represents an internal endpoint.
func IsVirtual(handler Handler) bool {
	virtual, ok := handler.(interface{ IsVirtual() bool })
	return ok && virtual.IsVirtual()
}
