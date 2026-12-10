package proxy

import (
	"context"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
)

// Dependencies contains the instance's dependencies for registered proxy factories.
type Dependencies struct {
	Policy      *policy.Instance
	Stats       *stats.Instance
	DNS         dns.Client
	FakeDNS     dns.FakeDNSEngine
	Router      *router.Router
	Dispatcher  routing.Dispatcher
	Outbound    outbound.HandlerCollection
	Observatory observatory.Observatory
}

type dependenciesKey struct{}

func ContextWithDependencies(ctx context.Context, deps Dependencies) context.Context {
	return context.WithValue(ctx, dependenciesKey{}, deps)
}

func DependenciesFromContext(ctx context.Context) Dependencies {
	deps, _ := ctx.Value(dependenciesKey{}).(Dependencies)
	return deps
}
