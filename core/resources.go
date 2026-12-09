package core

import (
	"context"
	"reflect"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
)

type instanceResources struct {
	mu     sync.Mutex
	byType map[reflect.Type]common.Closable
	closed bool
}

type instanceResourcesKey struct{}

func resourcesFromContext(ctx context.Context) *instanceResources {
	if r, ok := ctx.Value(instanceResourcesKey{}).(*instanceResources); ok {
		return r
	}
	if s := FromContext(ctx); s != nil {
		return &s.resources
	}
	return nil
}

// ContextWithInstanceResources associates an operation with the resources of
// its owning instance, without changing the session context. Internal API.
func ContextWithInstanceResources(ctx context.Context, s *Instance) context.Context {
	if s == nil || resourcesFromContext(ctx) == &s.resources {
		return ctx
	}
	return context.WithValue(ctx, instanceResourcesKey{}, &s.resources)
}

// GetOrCreateInstanceResource returns the instance's shared resource of type T,
// or the zero value of T if ctx has no owner. Close releases the resource and
// prevents it from being recreated. The factory runs under the resource lock
// and must not call back into the instance. Internal API.
func GetOrCreateInstanceResource[T common.Closable](ctx context.Context, create func() T) (T, error) {
	var zero T
	r := resourcesFromContext(ctx)
	if r == nil {
		return zero, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return zero, errors.New("Xray instance is closed")
	}
	key := reflect.TypeFor[T]()
	if resource, ok := r.byType[key]; ok {
		return resource.(T), nil
	}
	if r.byType == nil {
		r.byType = make(map[reflect.Type]common.Closable)
	}
	resource := create()
	r.byType[key] = resource
	return resource, nil
}

func (r *instanceResources) close() error {
	r.mu.Lock()
	resources := r.byType
	r.byType = nil
	r.closed = true
	r.mu.Unlock()

	var errs []error
	for _, resource := range resources {
		if err := resource.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Combine(errs...)
}
