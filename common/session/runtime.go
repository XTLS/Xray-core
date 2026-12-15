package session

import "context"

type runningCheckKey struct{}

func ContextWithRunningCheck(ctx context.Context, isRunning func() bool) context.Context {
	return context.WithValue(ctx, runningCheckKey{}, isRunning)
}

func RunningCheckFromContext(ctx context.Context) func() bool {
	isRunning, _ := ctx.Value(runningCheckKey{}).(func() bool)
	return isRunning
}

// DetachedContext starts a new session with the same instance lifecycle.
func DetachedContext(ctx context.Context) context.Context {
	if isRunning := RunningCheckFromContext(ctx); isRunning != nil {
		return ContextWithRunningCheck(context.Background(), isRunning)
	}
	return context.Background()
}
