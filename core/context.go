package core

import (
	"context"

	"github.com/xtls/xray-core/common/session"
	xruntime "github.com/xtls/xray-core/core/runtime"
)

// FromContext returns the Xray instance carried by ctx.
func FromContext(ctx context.Context) *Instance { return xruntime.FromContext(ctx) }

// MustFromContext returns the Xray instance carried by ctx, or panics if absent.
func MustFromContext(ctx context.Context) *Instance { return xruntime.MustFromContext(ctx) }

func withInstance(ctx context.Context, instance *Instance) context.Context {
	if FromContext(ctx) == instance {
		return ctx
	}
	return session.ContextWithInstance(ctx, instance)
}
