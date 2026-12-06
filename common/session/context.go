package session

import "context"

type sessionKey struct{}

// WithSession attaches a runtime session to ctx.
func WithSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, sessionKey{}, s)
}

// FromContext returns the runtime session, if present.
func FromContext(ctx context.Context) *Session {
	s, _ := ctx.Value(sessionKey{}).(*Session)
	return s
}

// Update attaches a modified shallow copy of the session to a child context.
// Inbound, outbound and content metadata remain shared unless fn replaces them.
func Update(ctx context.Context, fn func(s *Session)) context.Context {
	var child Session
	if parent := FromContext(ctx); parent != nil {
		child = *parent
	}
	fn(&child)
	return WithSession(ctx, &child)
}

// ForkForMux attaches a session for a new mux stream to a child context.
func ForkForMux(ctx context.Context) context.Context {
	return WithSession(ctx, FromContext(ctx).ForkForMux())
}
