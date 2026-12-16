package ctx

import "context"

type SessionKey int

// ID of a session.
type ID uint32

const (
	idSessionKey SessionKey = 0
)

// ContextWithID returns a new context with the given ID.
func ContextWithID(ctx context.Context, id ID) context.Context {
	return context.WithValue(ctx, idSessionKey, id)
}

// IDFromContext returns ID in this context, or 0 if not contained.
func IDFromContext(ctx context.Context) ID {
	if id, ok := ctx.Value(idSessionKey).(ID); ok {
		return id
	}
	return 0
}

// ContextWithParents returns a new context derived from the father
// but also cancels when the mother is done.
func ContextWithParents(father, mother context.Context) (context.Context, context.CancelFunc) {
	child, cancel := context.WithCancel(father)
	if mother == nil {
		return child, cancel
	}
	if mother.Err() != nil {
		cancel()
		return child, cancel
	}
	stop := context.AfterFunc(mother, cancel)
	newCancel := func() {
		stop()
		cancel()
	}
	return child, newCancel
}
