package core

import (
	"context"

	xruntime "github.com/xtls/xray-core/core/runtime"
)

// FromContext returns the Xray instance carried by ctx.
func FromContext(ctx context.Context) *Instance { return xruntime.FromContext(ctx) }

// MustFromContext returns the Xray instance carried by ctx, or panics if absent.
func MustFromContext(ctx context.Context) *Instance { return xruntime.MustFromContext(ctx) }
