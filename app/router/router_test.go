package router_test

import (
	"context"
	stdnet "net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	wireDNS "github.com/miekg/dns"
	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/proxyman"
	. "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/testing/mocks"
)

func TestSimpleRouter(t *testing.T) {
	config := &Config{
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_Tag{
					Tag: "test",
				},
				Networks: []net.Network{net.Network_TCP},
			},
		},
	}

	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	mockDNS := mocks.NewDNSClient(mockCtl)
	mockHs := mocks.NewOutboundManager(mockCtl)

	r := new(Router)
	common.Must(r.Init(context.TODO(), config, mockDNS, mockHs, nil))

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 80),
	}})
	route, err := r.PickRoute(ContextFromSession(ctx))
	common.Must(err)
	if tag := route.OutboundTag; tag != "test" {
		t.Error("expect tag 'test', bug actually ", tag)
	}
}

func TestSimpleBalancer(t *testing.T) {
	config := &Config{
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_BalancingTag{
					BalancingTag: "balance",
				},
				Networks: []net.Network{net.Network_TCP},
			},
		},
		BalancingRule: []*BalancingRule{
			{
				Tag:              "balance",
				OutboundSelector: []string{"test-"},
			},
		},
	}

	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	mockDNS := mocks.NewDNSClient(mockCtl)
	mockHs := mocks.NewOutboundManager(mockCtl)

	mockHs.EXPECT().Select(gomock.Eq([]string{"test-"})).Return([]string{"test"})

	r := new(Router)
	common.Must(r.Init(context.TODO(), config, mockDNS, mockHs, nil))

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 80),
	}})
	route, err := r.PickRoute(ContextFromSession(ctx))
	common.Must(err)
	if tag := route.OutboundTag; tag != "test" {
		t.Error("expect tag 'test', bug actually ", tag)
	}
}

/*

Do not work right now: need a full client setup

func TestLeastLoadBalancer(t *testing.T) {
	config := &Config{
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_BalancingTag{
					BalancingTag: "balance",
				},
				Networks: []net.Network{net.Network_TCP},
			},
		},
		BalancingRule: []*BalancingRule{
			{
				Tag:              "balance",
				OutboundSelector: []string{"test-"},
				Strategy:         "leastLoad",
				StrategySettings: serial.ToTypedMessage(&StrategyLeastLoadConfig{
					Baselines:   nil,
					Expected:    1,
				}),
			},
		},
	}

	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	mockDNS := mocks.NewDNSClient(mockCtl)
	mockHs := mocks.NewOutboundManager(mockCtl)

	mockHs.EXPECT().Select(gomock.Eq([]string{"test-"})).Return([]string{"test1"})

	r := new(Router)
	common.Must(r.Init(context.TODO(), config, mockDNS, mockHs, nil))
	ctx := session.ContextWithOutbound(context.Background(), &session.Outbound{Target: net.TCPDestination(net.DomainAddress("v2ray.com"), 80)})
	route, err := r.PickRoute(ContextFromSession(ctx))
	common.Must(err)
	if tag := route.OutboundTag; tag != "test1" {
		t.Error("expect tag 'test1', bug actually ", tag)
	}
}*/

func TestIPOnDemand(t *testing.T) {
	config := &Config{
		DomainStrategy: Config_IpOnDemand,
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_Tag{
					Tag: "test",
				},
				Ip: []*geodata.IPRule{
					{
						Value: &geodata.IPRule_Custom{
							Custom: &geodata.CIDRRule{
								Cidr: &geodata.CIDR{Ip: []byte{192, 168, 0, 0}, Prefix: 16},
							},
						},
					},
				},
			},
		},
	}

	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	mockDNS := mocks.NewDNSClient(mockCtl)
	mockDNS.EXPECT().LookupIP(gomock.Any(), gomock.Eq("example.com"), dns.IPOption{
		IPv4Enable: true,
		IPv6Enable: true,
		FakeEnable: false,
	}).Return([]net.IP{{192, 168, 0, 1}}, uint32(600), nil).Times(1)

	r := new(Router)
	common.Must(r.Init(context.TODO(), config, mockDNS, nil, nil))

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 80),
	}})
	input := ContextFromSession(ctx)
	route, err := r.PickRoute(input)
	common.Must(err)
	if got := route.GetTargetIPs(); len(got) != 1 || !got[0].Equal(net.IP{192, 168, 0, 1}) {
		t.Fatalf("unexpected resolved target: %v", got)
	}
	if got := input.GetTargetIPs(); len(got) != 0 {
		t.Fatalf("lookup changed original target: %v", got)
	}
	if tag := route.OutboundTag; tag != "test" {
		t.Error("expect tag 'test', bug actually ", tag)
	}
}

func TestIPIfNonMatchDomain(t *testing.T) {
	config := &Config{
		DomainStrategy: Config_IpIfNonMatch,
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_Tag{
					Tag: "test",
				},
				Ip: []*geodata.IPRule{
					{
						Value: &geodata.IPRule_Custom{
							Custom: &geodata.CIDRRule{
								Cidr: &geodata.CIDR{Ip: []byte{192, 168, 0, 0}, Prefix: 16},
							},
						},
					},
				},
			},
		},
	}

	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	mockDNS := mocks.NewDNSClient(mockCtl)
	mockDNS.EXPECT().LookupIP(gomock.Any(), gomock.Eq("example.com"), dns.IPOption{
		IPv4Enable: true,
		IPv6Enable: true,
		FakeEnable: false,
	}).Return([]net.IP{{192, 168, 0, 1}}, uint32(600), nil).AnyTimes()

	r := new(Router)
	common.Must(r.Init(context.TODO(), config, mockDNS, nil, nil))

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 80),
	}})
	route, err := r.PickRoute(ContextFromSession(ctx))
	common.Must(err)
	if tag := route.OutboundTag; tag != "test" {
		t.Error("expect tag 'test', bug actually ", tag)
	}
}

func TestIPIfNonMatchIP(t *testing.T) {
	config := &Config{
		DomainStrategy: Config_IpIfNonMatch,
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_Tag{
					Tag: "test",
				},
				Ip: []*geodata.IPRule{
					{
						Value: &geodata.IPRule_Custom{
							Custom: &geodata.CIDRRule{
								Cidr: &geodata.CIDR{Ip: []byte{127, 0, 0, 0}, Prefix: 8},
							},
						},
					},
				},
			},
		},
	}

	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	mockDNS := mocks.NewDNSClient(mockCtl)

	r := new(Router)
	common.Must(r.Init(context.TODO(), config, mockDNS, nil, nil))

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.LocalHostIP, 80),
	}})
	route, err := r.PickRoute(ContextFromSession(ctx))
	common.Must(err)
	if tag := route.OutboundTag; tag != "test" {
		t.Error("expect tag 'test', bug actually ", tag)
	}
}

func writeIntegrationRouteScript(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "route.lua")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRouterScriptDNSDispatcherReentry(t *testing.T) {
	conn, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*stdnet.UDPAddr).Port
	ready, stopped := make(chan struct{}), make(chan error, 1)
	var queries atomic.Int32
	server := &wireDNS.Server{
		PacketConn: conn,
		NotifyStartedFunc: func() {
			close(ready)
		},
		Handler: wireDNS.HandlerFunc(func(w wireDNS.ResponseWriter, query *wireDNS.Msg) {
			queries.Add(1)
			response := new(wireDNS.Msg).SetReply(query)
			for _, question := range query.Question {
				if question.Name == "nested.example." && question.Qtype == wireDNS.TypeA {
					response.Answer = append(response.Answer, &wireDNS.A{
						Hdr: wireDNS.RR_Header{Name: question.Name, Rrtype: wireDNS.TypeA, Class: wireDNS.ClassINET, Ttl: 60},
						A:   stdnet.IP{127, 0, 0, 7},
					})
				}
			}
			if err := w.WriteMsg(response); err != nil {
				t.Error(err)
			}
		}),
	}
	go func() { stopped <- server.ActivateAndServe() }()
	defer func() {
		server.Shutdown()
		select {
		case err := <-stopped:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("DNS server did not stop")
		}
	}()
	select {
	case <-ready:
	case err := <-stopped:
		t.Fatalf("DNS server startup: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("DNS server did not start")
	}

	dnsScript := writeIntegrationRouteScript(t, `
local server = require("xray.dns").Servers[1]
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    return server:Query(domain, ipv4, ipv6, fake)
end`)
	routerScript := writeIntegrationRouteScript(t, `
local router = require("xray.router")
local dns = require("xray.dns")
local matcher = require("xray.geodata").BuildIPMatcher("127.0.0.7")
local active = false
function HandleRoute(ctx, inbound, sourcePort, targetPort, localPort, domain, network,
    protocol, user, vlessRoute, skipDNSResolve)
    assert(not active, "borrowed Router VM reentered")
    if inbound == "dns" then
        assert(network == router.NetworkUDP and skipDNSResolve == false)
        return "direct", "dns-route"
    end
    active = true
    local ips, ttl, err = dns.Query("nested.example", true, false, false)
    assert(not err and matcher:AnyMatch(ips) and active)
    active = false
    return "direct", "outer-route"
end`)
	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&appdns.Config{
				Tag: "dns", Script: dnsScript, DisableCache: true,
				NameServer: []*appdns.NameServer{{
					Id: "upstream", TimeoutMs: 1000,
					Address: &net.Endpoint{
						Network: net.Network_UDP,
						Address: &net.IPOrDomain{Address: &net.IPOrDomain_Ip{Ip: []byte{127, 0, 0, 1}}},
						Port:    uint32(port),
					},
				}},
			}),
			serial.ToTypedMessage(&Config{Script: routerScript}),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{
			{Tag: "default", ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Block, Delay: &freedom.Range{}}}})},
			{Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{
				Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
			})},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	r := instance.Router
	route, err := r.PickRoute(ContextFromSession(session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.DomainAddress("example.com"), 80)}})))
	if err != nil || route.OutboundTag != "direct" || route.RuleTag != "outer-route" {
		t.Fatalf("nested DNS routing = %v, %v", route, err)
	}
	if queries.Load() == 0 {
		t.Fatal("DNS query did not pass through the dispatcher")
	}
}

func TestDisabledRouter(t *testing.T) {
	r := new(Router)
	if route, err := r.PickRoute(nil); route != nil || err != common.ErrNoClue {
		t.Errorf("PickRoute() = %v, %v", route, err)
	}
	if err := r.AddRule(nil, false); err != common.ErrNoClue {
		t.Errorf("AddRule() = %v, want ErrNoClue", err)
	}
	if err := r.RemoveRule("test"); err != common.ErrNoClue {
		t.Errorf("RemoveRule() = %v, want ErrNoClue", err)
	}
	if rules := r.ListRule(); rules != nil {
		t.Errorf("ListRule() = %v, want nil", rules)
	}
}
