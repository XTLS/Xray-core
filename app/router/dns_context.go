package router

import (
	"context"

	dns "github.com/xtls/xray-core/app/dns/types"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// ResolvableContext is an implementation of routing.Context, with domain resolving capability.
type ResolvableContext struct {
	routing.Context
	ctx       context.Context
	dnsClient dns.Client
	cacheIPs  []net.IP
	hasError  bool
}

// GetTargetIPs overrides original routing.Context's implementation.
func (ctx *ResolvableContext) GetTargetIPs() []net.IP {
	if len(ctx.cacheIPs) > 0 {
		return ctx.cacheIPs
	}

	if ctx.hasError {
		return nil
	}

	if domain := ctx.GetTargetDomain(); len(domain) != 0 {
		queryCtx := ctx.ctx
		if rc, ok := ctx.Context.(*routing_session.Context); ok && rc.Ctx != nil {
			queryCtx = rc.Ctx
		}
		if queryCtx == nil {
			queryCtx = context.Background()
		}
		ips, _, err := ctx.dnsClient.LookupIP(queryCtx, domain, dns.IPOption{
			IPv4Enable: true,
			IPv6Enable: true,
			FakeEnable: false,
		})
		if err == nil {
			ctx.cacheIPs = ips
			return ips
		}
		errors.LogInfoInner(queryCtx, err, "resolve ip for ", domain)
	}

	if ips := ctx.Context.GetTargetIPs(); len(ips) != 0 {
		ctx.cacheIPs = ips
		return ips
	}

	ctx.hasError = true
	return nil
}

// ContextWithDNSClient creates a new routing context with domain resolving capability.
// Resolved domain IPs can be retrieved by GetTargetIPs().
func ContextWithDNSClient(ctx routing.Context, client dns.Client) routing.Context {
	return &ResolvableContext{Context: ctx, dnsClient: client}
}

func contextWithDNSClient(base context.Context, ctx routing.Context, client dns.Client) routing.Context {
	return &ResolvableContext{Context: ctx, ctx: base, dnsClient: client}
}

// ResolvedIPs returns a prior lookup result without triggering DNS.
func (ctx *ResolvableContext) ResolvedIPs() []net.IP { return ctx.cacheIPs }
