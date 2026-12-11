//go:build linux && !android

package tun_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	proxydns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/tun"
)

const (
	routeTestInboundTag = "tun"
	routeTestSource     = "192.168.100.1"
	routeTestDNSAddress = "192.168.100.2"
)

// port53Rule sends DNS queries arriving from the interface to the dns outbound.
func port53Rule() *router.RoutingRule {
	return &router.RoutingRule{
		InboundTag: []string{routeTestInboundTag},
		PortList:   &net.PortList{Range: []*net.PortRange{net.SinglePortRange(53)}},
		TargetTag:  &router.RoutingRule_Tag{Tag: "dns"},
	}
}

// sourceBlockRule diverts traffic from one address, which is the shape of a rule
// that only matches because the real request carries a source.
func sourceBlockRule(ip []byte) *router.RoutingRule {
	return &router.RoutingRule{
		SourceIp: []*geodata.IPRule{{
			Value: &geodata.IPRule_Custom{
				Custom: &geodata.CIDRRule{
					Cidr: &geodata.CIDR{Ip: ip, Prefix: 32},
				},
			},
		}},
		TargetTag: &router.RoutingRule_Tag{Tag: "block"},
	}
}

// newRouteTestContext builds a real but unstarted instance: no TUN device, no
// running resolver.
func newRouteTestContext(t *testing.T, withDNSApp bool, nameServers []*appdns.NameServer, rules []*router.RoutingRule) context.Context {
	t.Helper()

	apps := []*serial.TypedMessage{
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.InboundConfig{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		serial.ToTypedMessage(&router.Config{Rule: rules}),
	}
	if withDNSApp {
		apps = append(apps, serial.ToTypedMessage(&appdns.Config{NameServer: nameServers}))
	}

	instance, err := core.New(&core.Config{
		App: apps,
		Outbound: []*core.OutboundHandlerConfig{
			{Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{})},
			{Tag: "dns", ProxySettings: serial.ToTypedMessage(&proxydns.Config{})},
			{Tag: "block", ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Block, Delay: &freedom.Range{}}}})},
		},
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	t.Cleanup(func() { _ = instance.Close() })

	return proxy.ContextWithDependencies(context.Background(), proxy.Dependencies{
		DNS: instance.DNS(), Router: instance.Router(), Outbound: instance.OutboundManager(),
	})
}

func udpNameServer(ip []byte) []*appdns.NameServer {
	return []*appdns.NameServer{{
		Address: &net.Endpoint{
			Network: net.Network_UDP,
			Address: &net.IPOrDomain{Address: &net.IPOrDomain_Ip{Ip: ip}},
			Port:    53,
		},
	}}
}

// localNameServer is a name server pointed at "localhost", which app/dns
// resolves through the system resolver.
func localNameServer() *appdns.NameServer {
	return &appdns.NameServer{
		Address: &net.Endpoint{
			Network: net.Network_UDP,
			Address: &net.IPOrDomain{Address: &net.IPOrDomain_Domain{Domain: "localhost"}},
			Port:    53,
		},
	}
}

// These drive a real core.Instance DNS client and router. verifyDNSRouting is
// the same function ConfigureSystemDNS calls, so a false positive here is a
// false positive in the takeover decision itself, which is what assertions on
// the resolvectl arguments could never catch.
func TestVerifyDNSRoutingDecisions(t *testing.T) {
	tests := []struct {
		name        string
		withDNSApp  bool
		nameServers []*appdns.NameServer
		rules       []*router.RoutingRule
		wantErr     string
	}{
		{
			name:        "independent upstream reaches the dns outbound",
			withDNSApp:  true,
			nameServers: udpNameServer([]byte{9, 9, 9, 9}),
			rules:       []*router.RoutingRule{port53Rule()},
			wantErr:     "",
		},
		{
			name:    "no dns section falls back to the system resolver",
			rules:   []*router.RoutingRule{port53Rule()},
			wantErr: "system resolver",
		},
		{
			name:       "dns section without name servers falls back too",
			withDNSApp: true,
			rules:      []*router.RoutingRule{port53Rule()},
			wantErr:    "system resolver",
		},
		{
			// An independent upstream is not enough on its own: name servers are
			// selected per domain, so a local one can still be the one chosen.
			// The refusal is deliberately domain-agnostic for that reason.
			name:        "a local name server alongside an independent one",
			withDNSApp:  true,
			nameServers: append(udpNameServer([]byte{9, 9, 9, 9}), localNameServer()),
			rules:       []*router.RoutingRule{port53Rule()},
			wantErr:     "system resolver",
		},
		{
			name:       "a rule on the interface address diverts the real query",
			withDNSApp: true, nameServers: udpNameServer([]byte{9, 9, 9, 9}),
			rules: []*router.RoutingRule{
				sourceBlockRule([]byte{192, 168, 100, 1}),
				port53Rule(),
			},
			wantErr: "does not handle DNS",
		},
		{
			name:       "a rule on another address does not match it",
			withDNSApp: true, nameServers: udpNameServer([]byte{9, 9, 9, 9}),
			rules: []*router.RoutingRule{
				sourceBlockRule([]byte{10, 0, 0, 1}),
				port53Rule(),
			},
			wantErr: "",
		},
		{
			name:       "no rule matches the query",
			withDNSApp: true, nameServers: udpNameServer([]byte{9, 9, 9, 9}),
			wantErr: "no route",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := newRouteTestContext(t, tt.withDNSApp, tt.nameServers, tt.rules)
			err := tun.VerifyDNSRoutingForTest(ctx, routeTestInboundTag, routeTestSource, routeTestDNSAddress)

			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected the takeover to be accepted, got: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected the takeover to be refused with %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tt.wantErr)
			}
		})
	}
}

// Without an IPv4 gateway, the takeover uses the first IPv6 one, and the probe
// carries IPv6 addresses.
func TestVerifyDNSRoutingIPv6(t *testing.T) {
	ctx := newRouteTestContext(t, true, udpNameServer([]byte{9, 9, 9, 9}), []*router.RoutingRule{port53Rule()})
	if err := tun.VerifyDNSRoutingForTest(ctx, routeTestInboundTag, "fc00::1", "fc00::2"); err != nil {
		t.Fatalf("expected the takeover to be accepted, got: %v", err)
	}
	if err := tun.VerifyDNSRoutingForTest(ctx, routeTestInboundTag, routeTestSource, "fc00::2"); err == nil {
		t.Fatal("expected mixed IPv4 and IPv6 addresses to be refused")
	}
}
