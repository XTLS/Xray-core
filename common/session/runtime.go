package session

import "context"

// Instance owns the context from which independent sessions are derived.
type Instance interface {
	Context() context.Context
	IsRunning() bool
}

type instanceKey struct{}

func ContextWithInstance(ctx context.Context, instance Instance) context.Context {
	return context.WithValue(ctx, instanceKey{}, instance)
}

func InstanceFromContext(ctx context.Context) Instance {
	instance, _ := ctx.Value(instanceKey{}).(Instance)
	return instance
}

// DetachedContext starts independent work at the instance root, outside the calling session.
func DetachedContext(ctx context.Context) context.Context {
	if instance := InstanceFromContext(ctx); instance != nil {
		return instance.Context()
	}
	return context.Background()
}
