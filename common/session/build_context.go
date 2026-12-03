package session

import (
	"context"

	"github.com/xtls/xray-core/features/outbound"
)

type buildContextKey int

// These keys carry build-time values for CreateObject outside the runtime Session.
const (
	fullHandlerKey buildContextKey = iota
	streamSettingsKey
	sockoptSessionKey
)

func ContextWithFullHandler(ctx context.Context, handler outbound.Handler) context.Context {
	return context.WithValue(ctx, fullHandlerKey, handler)
}

func FullHandlerFromContext(ctx context.Context) outbound.Handler {
	handler, _ := ctx.Value(fullHandlerKey).(outbound.Handler)
	return handler
}

func ContextWithStreamSettings(ctx context.Context, streamSettings any) context.Context {
	return context.WithValue(ctx, streamSettingsKey, streamSettings)
}

func StreamSettingsFromContext(ctx context.Context) any {
	return ctx.Value(streamSettingsKey)
}

func ContextWithSockopt(ctx context.Context, s *Sockopt) context.Context {
	return context.WithValue(ctx, sockoptSessionKey, s)
}

func SockoptFromContext(ctx context.Context) *Sockopt {
	sockopt, _ := ctx.Value(sockoptSessionKey).(*Sockopt)
	return sockopt
}
