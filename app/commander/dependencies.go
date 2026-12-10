package commander

import (
	"context"

	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/core/configpb"
)

// Dependencies supplies the built-in service factories with their instance's components.
type Dependencies struct {
	Logger      *log.Instance
	Observatory observatory.Observatory
	Router      *router.Router
	Stats       *stats.Instance
	Inbound     *inbound.Manager
	Outbound    *outbound.Manager
	AddInbound  func(*configpb.InboundHandlerConfig) error
	AddOutbound func(*configpb.OutboundHandlerConfig) error
}

type dependenciesKey struct{}

func DependenciesFromContext(ctx context.Context) Dependencies {
	deps, _ := ctx.Value(dependenciesKey{}).(Dependencies)
	return deps
}
