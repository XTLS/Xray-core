package router

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// IPs carries explicit address lists for route probes without a live session.
type IPs struct {
	Source, Target, Local []net.IP
}

// Context is the input to one route lookup.
type Context struct {
	InboundTag     string
	TargetDomain   string
	Protocol       string
	User           string
	Attributes     map[string]string
	IPs            *IPs
	Network        net.Network
	SourcePort     net.Port
	TargetPort     net.Port
	LocalPort      net.Port
	VlessRoute     net.Port
	UserLevel      uint16
	SkipDNSResolve bool

	ctx      context.Context
	inbound  *session.Inbound
	outbound *session.Outbound
	lookup   *targetLookup
}

// Session addresses are converted only when a rule requests them.
func endpointIPs(d net.Destination) []net.IP {
	if d.IsValid() && d.Address != nil && d.Address.Family().IsIP() {
		return []net.IP{d.Address.IP()}
	}
	return nil
}

func (c *Context) GetSourceIPs() []net.IP {
	if in := c.inbound; in != nil {
		return endpointIPs(in.Source)
	}
	if c.IPs != nil {
		return c.IPs.Source
	}
	return nil
}

func (c *Context) GetLocalIPs() []net.IP {
	if in := c.inbound; in != nil {
		return endpointIPs(in.Local)
	}
	if c.IPs != nil {
		return c.IPs.Local
	}
	return nil
}

func (c *Context) originalIPs() []net.IP {
	if c.outbound != nil {
		return endpointIPs(c.outbound.Target)
	}
	if c.IPs != nil {
		return c.IPs.Target
	}
	return nil
}

// ContextFromSession collects the fields used during route selection.
func ContextFromSession(ctx context.Context) *Context {
	outbounds := session.OutboundsFromContext(ctx)
	c := &Context{ctx: ctx, inbound: session.InboundFromContext(ctx)}
	if in := c.inbound; in != nil {
		c.InboundTag, c.VlessRoute = in.Tag, in.VlessRoute
		if in.Source.IsValid() {
			c.SourcePort = in.Source.Port
		}
		if in.Local.IsValid() {
			c.LocalPort = in.Local.Port
		}
		if in.User != nil {
			c.User, c.UserLevel = in.User.Email, uint16(in.User.Level)
		}
	}
	if len(outbounds) > 0 {
		c.outbound = outbounds[len(outbounds)-1]
	}
	if ob := c.outbound; ob != nil {
		c.Network = ob.Target.Network
		if ob.Target.IsValid() {
			c.TargetPort = ob.Target.Port
			if ob.RouteTarget.IsValid() && ob.RouteTarget.Address != nil && ob.RouteTarget.Address.Family().IsDomain() {
				c.TargetDomain = ob.RouteTarget.Address.Domain()
			} else if ob.Target.Address != nil && ob.Target.Address.Family().IsDomain() {
				c.TargetDomain = ob.Target.Address.Domain()
			}
		}
	}
	if content := session.ContentFromContext(ctx); content != nil {
		c.Protocol, c.Attributes, c.SkipDNSResolve = content.Protocol, content.Attributes, content.SkipDNSResolve
	}
	return c
}

// TestRoute and routing statistics subscribers can read the same result concurrently.
type targetLookup struct {
	sync.Mutex
	client dns.Client
	ips    []net.IP
}

// ContextWithDNSClient enables lazy resolution without changing the original route input.
func ContextWithDNSClient(c *Context, client dns.Client) *Context {
	return contextWithDNSClient(context.Background(), c, client)
}

func contextWithDNSClient(base context.Context, c *Context, client dns.Client) *Context {
	if c.TargetDomain == "" || client == nil {
		return c
	}
	resolved := *c
	if resolved.ctx == nil {
		resolved.ctx = base
	}
	resolved.lookup = &targetLookup{client: client}
	return &resolved
}

// GetTargetIPs resolves a domain at most once, retaining the original IPs on error.
func (c *Context) GetTargetIPs() []net.IP {
	q := c.lookup
	if q == nil {
		return c.originalIPs()
	}
	q.Lock()
	defer q.Unlock()
	if q.client != nil {
		ips, _, err := q.client.LookupIP(c.ctx, c.TargetDomain, dns.IPOption{IPv4Enable: true, IPv6Enable: true})
		q.client = nil
		if err != nil {
			q.ips = c.originalIPs()
			errors.LogInfoInner(c.ctx, err, "resolve ip for ", c.TargetDomain)
		} else {
			q.ips = ips
		}
	}
	return q.ips
}
