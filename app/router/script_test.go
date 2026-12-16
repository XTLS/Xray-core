package router

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	featureDNS "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
)

type luaRouteDNSClient struct {
	featureDNS.Client
	lookup func(string, featureDNS.IPOption) ([]net.IP, uint32, error)
}

func (d *luaRouteDNSClient) LookupIP(_ context.Context, domain string, option featureDNS.IPOption) ([]net.IP, uint32, error) {
	return d.lookup(domain, option)
}

type luaRouteOutboundManager struct{ outbound.Manager }

func (*luaRouteOutboundManager) Select(selectors []string) []string { return selectors }

func writeRouteScript(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "route.lua")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func startLuaRouter(t *testing.T, script string, d featureDNS.Client, config *Config) *Router {
	t.Helper()
	if config == nil {
		config = &Config{}
	}
	config.Script = writeRouteScript(t, script)
	r := new(Router)
	if err := r.Init(context.Background(), config, d, &luaRouteOutboundManager{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	return r
}

func TestRouterScriptStartup(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		compileError bool
	}{
		{"syntax error", "function HandleRoute(", true},
		{"missing hook", "value = 1", false},
		{"invalid hook", "HandleRoute = true", false},
		{"initialization error", `error("setup failed")`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := new(Router)
			err := r.Init(context.Background(), &Config{Script: writeRouteScript(t, tc.script)}, nil, nil, nil)
			if tc.compileError {
				if r.script != nil || err == nil || !strings.Contains(err.Error(), "failed to prepare routing script") {
					t.Fatalf("Init = %v; want no engine and script preparation error", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if r.script.program == nil || r.script.pool != nil {
				t.Fatal("Init did not compile the script without starting its pool")
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if err := r.Start(); err == nil {
				t.Fatal("Start accepted an invalid routing script")
			}
			if r.script.pool != nil {
				t.Fatal("Start retained a script pool after failure")
			}
		})
	}
}

func TestRouterScriptProgramSnapshot(t *testing.T) {
	path := writeRouteScript(t, `function HandleRoute() return "compiled", "compiled-rule" end`)
	engine, err := newScriptEngine(path)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := engine.start(&Router{ctx: context.Background()}); err != nil {
		t.Fatal(err)
	}
	route, err := engine.pickRoute(newLuaRouteTestContext())
	if err != nil || route == nil || route.GetOutboundTag() != "compiled" || route.GetRuleTag() != "compiled-rule" {
		t.Fatalf("route = %v, %v; want compiled, compiled-rule", route, err)
	}
}

func TestRouterScriptRouting(t *testing.T) {
	for _, tc := range []struct {
		name, body        string
		wantTag, wantRule string
		wantErr           error
		wantMessage       string
		wantCalls         string
	}{
		{name: "route", body: `return "lua-out", "lua-rule"`, wantTag: "lua-out", wantRule: "lua-rule", wantCalls: "2"},
		{name: "no match", body: `return nil`, wantErr: common.ErrNoClue, wantCalls: "2"},
		{name: "empty tag", body: `return ""`, wantErr: common.ErrNoClue, wantCalls: "2"},
		{name: "balancer error", body: `local tag, err = router.PickOutbound("missing"); return tag, nil, err`, wantMessage: "not found", wantCalls: "2"},
		{name: "string error", body: `return nil, nil, "blocked"`, wantMessage: "blocked", wantCalls: "2"},
		{name: "invalid tag", body: `return false`, wantMessage: "outboundTag", wantCalls: "2"},
		{name: "invalid rule", body: `return "lua-out", false`, wantMessage: "ruleTag", wantCalls: "2"},
		{name: "execution error", body: `error("execution failed")`, wantMessage: "execution failed", wantCalls: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dnsCalls atomic.Int32
			d := &luaRouteDNSClient{lookup: func(string, featureDNS.IPOption) ([]net.IP, uint32, error) {
				dnsCalls.Add(1)
				return []net.IP{{1, 2, 3, 4}}, 60, nil
			}}
			script := `
local router = require("xray.router")
local calls = 0
function HandleRoute(ctx, inbound)
    calls = calls + 1
    if inbound == "count" then return "lua-out", tostring(calls) end
    ` + tc.body + `
end
`
			r := startLuaRouter(t, script, d, &Config{
				DomainStrategy: Config_IpOnDemand,
				Rule: []*RoutingRule{{
					TargetTag: &RoutingRule_Tag{Tag: "json-out"},
					Networks:  []net.Network{net.Network_TCP},
				}},
			})
			ctx := newLuaRouteTestContext()
			ctx.Content.SkipDNSResolve = false
			route, err := r.PickRoute(ctx)
			switch {
			case tc.wantErr != nil:
				if err != tc.wantErr {
					t.Fatalf("route error = %v, want %v", err, tc.wantErr)
				}
			case tc.wantMessage != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantMessage) {
					t.Fatalf("route error = %v, want %q", err, tc.wantMessage)
				}
			case err != nil:
				t.Fatal(err)
			}
			if tc.wantTag == "" {
				if route != nil {
					t.Fatalf("route = %v, want nil", route)
				}
			} else if route == nil || route.GetOutboundTag() != tc.wantTag || route.GetRuleTag() != tc.wantRule || route.(*Route).Context != ctx {
				t.Fatalf("route = %v; want %q, %q and original context", route, tc.wantTag, tc.wantRule)
			}

			ctx.Inbound.Tag = "count"
			route, err = r.PickRoute(ctx)
			if err != nil || route == nil || route.GetOutboundTag() != "lua-out" || route.GetRuleTag() != tc.wantCalls {
				t.Fatalf("next route = %v, %v; want lua-out, calls %s", route, err, tc.wantCalls)
			}
			if dnsCalls.Load() != 0 {
				t.Fatal("script routing implicitly resolved DNS")
			}
		})
	}
}

func TestRouterScriptModules(t *testing.T) {
	ips := []net.IP{{127, 0, 0, 7}}
	calls := 0
	d := &luaRouteDNSClient{lookup: func(domain string, option featureDNS.IPOption) ([]net.IP, uint32, error) {
		calls++
		if domain != "mixed.example." || !option.IPv4Enable || option.IPv6Enable || !option.FakeEnable {
			t.Fatalf("dns.Query arguments = %q, %+v", domain, option)
		}
		return ips, 17, nil
	}}
	r := startLuaRouter(t, `
local dns = require("xray.dns")
local matcher = require("xray.geodata").BuildIPMatcher("127.0.0.0/8")
assert(dns.Servers == nil and type(dns.Query) == "function")
assert(type(require("xray.log").Info) == "function")
function HandleRoute(ctx, inbound, sourcePort, targetPort, localPort, domain)
    local ips, ttl, err = dns.Query(domain, true, false, true)
    assert(not err and ttl == 17)
    assert(matcher:AnyMatch(ips) and matcher:AnyMatch(ctx:GetTargetIPs()))
    return "out"
end`, d, nil)
	if _, err := r.PickRoute(newLuaRouteTestContext()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("DNS calls = %d, want 1", calls)
	}
}

func TestRouterScriptBalancerReload(t *testing.T) {
	config := func(tag string) *Config {
		return &Config{BalancingRule: []*BalancingRule{{
			Tag: "balance", Strategy: "roundrobin", OutboundSelector: []string{tag},
		}}}
	}
	r := startLuaRouter(t, `
local router = require("xray.router")
function HandleRoute()
    local tag, err = router.PickOutbound("balance")
    return tag, "balanced", err
end`, nil, config("old"))
	pick := func(want string) {
		t.Helper()
		route, err := r.PickRoute(&routing_session.Context{})
		if err != nil || route.GetOutboundTag() != want || route.GetRuleTag() != "balanced" {
			t.Fatalf("route = %v, %v, want %q", route, err, want)
		}
	}

	pick("old")
	if err := r.SetOverrideTarget("balance", "override"); err != nil {
		t.Fatal(err)
	}
	pick("override")
	if err := r.SetOverrideTarget("balance", ""); err != nil {
		t.Fatal(err)
	}
	if err := r.ReloadRules(config("new"), false); err != nil {
		t.Fatal(err)
	}
	pick("new")
}

func TestRouterScriptConcurrentBalancerReload(t *testing.T) {
	config := func(tag string) *Config {
		return &Config{BalancingRule: []*BalancingRule{{
			Tag: "balance", Strategy: "roundrobin", OutboundSelector: []string{tag},
		}}}
	}
	r := startLuaRouter(t, `
local router = require("xray.router")
function HandleRoute()
    local tag, err = router.PickOutbound("balance")
    return tag, nil, err
end`, nil, config("a"))

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 20 {
				route, err := r.PickRoute(&routing_session.Context{})
				if err != nil {
					t.Errorf("PickRoute: %v", err)
					return
				}
				if tag := route.GetOutboundTag(); tag != "a" && tag != "b" {
					t.Errorf("unexpected tag %q", tag)
				}
			}
		})
	}
	wg.Go(func() {
		for range 20 {
			for _, tag := range []string{"a", "b"} {
				if err := r.ReloadRules(config(tag), false); err != nil {
					t.Error(err)
					return
				}
			}
		}
	})
	wg.Wait()
}
