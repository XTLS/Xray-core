package command

import (
	"strings"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/net"
)

// AsRoutingContext builds the same route input used for live sessions.
func AsRoutingContext(r *RoutingContext) *router.Context {
	return &router.Context{
		InboundTag: r.InboundTag,
		Network:    r.Network,
		IPs: &router.IPs{
			Source: mapBytesToIPs(r.SourceIPs),
			Target: mapBytesToIPs(r.TargetIPs),
			Local:  mapBytesToIPs(r.LocalIPs),
		},
		SourcePort:   net.Port(r.SourcePort),
		TargetPort:   net.Port(r.TargetPort),
		LocalPort:    net.Port(r.LocalPort),
		TargetDomain: r.TargetDomain,
		Protocol:     r.Protocol,
		User:         r.User,
		UserLevel:    uint16(r.UserLevel),
		Attributes:   r.Attributes,
		VlessRoute:   net.Port(r.VlessRoute),
	}
}

// AsRoutingRoute converts a routing API message into a route.
func AsRoutingRoute(r *RoutingContext) *router.Route {
	return &router.Route{
		Context:           AsRoutingContext(r),
		OutboundTag:       r.OutboundTag,
		OutboundGroupTags: r.OutboundGroupTags,
	}
}

var fieldMap = map[string]func(*RoutingContext, *router.Route){
	"inbound":        func(s *RoutingContext, r *router.Route) { s.InboundTag = r.InboundTag },
	"network":        func(s *RoutingContext, r *router.Route) { s.Network = r.Network },
	"ip_source":      func(s *RoutingContext, r *router.Route) { s.SourceIPs = mapIPsToBytes(r.GetSourceIPs()) },
	"ip_target":      func(s *RoutingContext, r *router.Route) { s.TargetIPs = mapIPsToBytes(r.GetTargetIPs()) },
	"ip_local":       func(s *RoutingContext, r *router.Route) { s.LocalIPs = mapIPsToBytes(r.GetLocalIPs()) },
	"port_source":    func(s *RoutingContext, r *router.Route) { s.SourcePort = uint32(r.SourcePort) },
	"port_target":    func(s *RoutingContext, r *router.Route) { s.TargetPort = uint32(r.TargetPort) },
	"port_local":     func(s *RoutingContext, r *router.Route) { s.LocalPort = uint32(r.LocalPort) },
	"user_level":     func(s *RoutingContext, r *router.Route) { s.UserLevel = uint32(r.UserLevel) },
	"domain":         func(s *RoutingContext, r *router.Route) { s.TargetDomain = r.TargetDomain },
	"protocol":       func(s *RoutingContext, r *router.Route) { s.Protocol = r.Protocol },
	"user":           func(s *RoutingContext, r *router.Route) { s.User = r.User },
	"attributes":     func(s *RoutingContext, r *router.Route) { s.Attributes = r.Attributes },
	"outbound_group": func(s *RoutingContext, r *router.Route) { s.OutboundGroupTags = r.OutboundGroupTags },
	"outbound":       func(s *RoutingContext, r *router.Route) { s.OutboundTag = r.OutboundTag },
}

// AsProtobufMessage takes selectors of fields and returns a function to convert *router.Route to protobuf RoutingContext.
func AsProtobufMessage(fieldSelectors []string) func(*router.Route) *RoutingContext {
	initializers := []func(*RoutingContext, *router.Route){}
	for field, init := range fieldMap {
		if len(fieldSelectors) == 0 { // If selectors not set, retrieve all fields
			initializers = append(initializers, init)
			continue
		}
		for _, selector := range fieldSelectors {
			if strings.HasPrefix(field, selector) {
				initializers = append(initializers, init)
				break
			}
		}
	}
	return func(ctx *router.Route) *RoutingContext {
		message := new(RoutingContext)
		for _, init := range initializers {
			init(message, ctx)
		}
		return message
	}
}

func mapBytesToIPs(bytes [][]byte) []net.IP {
	var ips []net.IP
	for _, rawIP := range bytes {
		ips = append(ips, net.IP(rawIP))
	}
	return ips
}

func mapIPsToBytes(ips []net.IP) [][]byte {
	var bytes [][]byte
	for _, ip := range ips {
		bytes = append(bytes, []byte(ip))
	}
	return bytes
}
