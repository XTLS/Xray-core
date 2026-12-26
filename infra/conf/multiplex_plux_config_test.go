package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/outbound"
)

func parseMultiplex(t *testing.T, raw string) *vless.Multiplex {
	t.Helper()
	var c conf.MultiplexConfig
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	m, err := c.Build()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMultiplexPluxDefaults(t *testing.T) {
	m := parseMultiplex(t, `{"plux":{}}`)
	if m == nil || m.Plux == nil {
		t.Fatalf("plux not materialized: %+v", m)
	}
	if m.Plux.Enabled != nil || m.Plux.Connections != vless.DefaultPluxConnections ||
		m.Plux.DedupWindow != vless.DefaultPluxDedupWindow || m.Plux.QueuePackets != vless.DefaultPluxQueuePackets ||
		m.Plux.IdleTimeoutMs != vless.DefaultPluxIdleTimeoutMs || m.Plux.RetryIntervalMs != vless.DefaultPluxRetryIntervalMs ||
		m.Plux.MaxPacketBytes != vless.DefaultPluxMaxPacketBytes {
		t.Fatalf("plux defaults: %+v", m.Plux)
	}
	if !m.PluxEnabled() {
		t.Fatal("explicit plux should stay enabled")
	}
}

func TestMultiplexPluxExplicit(t *testing.T) {
	m := parseMultiplex(t, `{"plux":{"enabled":false,"connections":4,"dedupWindow":128,"queuePackets":16,
		"idleTimeoutMs":1500,"retryIntervalMs":75,"maxPacketBytes":1024}}`)
	if m == nil || m.Plux == nil {
		t.Fatal("nil config")
	}
	p := m.Plux
	if p.Enabled == nil || *p.Enabled || p.Connections != 4 || p.DedupWindow != 128 ||
		p.QueuePackets != 16 || p.IdleTimeoutMs != 1500 || p.RetryIntervalMs != 75 || p.MaxPacketBytes != 1024 {
		t.Fatalf("plux fields: %+v", p)
	}
	if m.PluxEnabled() {
		t.Fatal("disabled plux reported enabled")
	}
}

func TestMultiplexPluxBounds(t *testing.T) {
	bad := []string{
		`{"plux":{"connections":1}}`,
		`{"plux":{"connections":9}}`,
		`{"plux":{"dedupWindow":7}}`,
		`{"plux":{"dedupWindow":4097}}`,
		`{"plux":{"queuePackets":1025}}`,
		`{"plux":{"idleTimeoutMs":99}}`,
		`{"plux":{"idleTimeoutMs":3600001}}`,
		`{"plux":{"retryIntervalMs":49}}`,
		`{"plux":{"retryIntervalMs":60001}}`,
		`{"plux":{"maxPacketBytes":63}}`,
		`{"plux":{"maxPacketBytes":8193}}`,
		`{"xudpProxyUDP443":"bogus"}`,
	}
	for _, raw := range bad {
		var c conf.MultiplexConfig
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			t.Fatalf("%s: json: %v", raw, err)
		}
		if m, err := c.Build(); err == nil {
			t.Fatalf("%s: accepted %+v", raw, m)
		}
	}
}

func TestMultiplexAllZeroStaysNil(t *testing.T) {
	if m := parseMultiplex(t, `{}`); m != nil {
		t.Fatalf("empty multiplex built as %+v", m)
	}
	if m := parseMultiplex(t, `{"switch":{}}`); m != nil {
		t.Fatalf("switch-only multiplex built as %+v", m)
	}
	if m := parseMultiplex(t, `{"plux":{}}`); m == nil || m.Plux == nil {
		t.Fatalf("plux-only multiplex = %+v", m)
	}
}

func TestVLESSXTSFlowsWithMultiplexConfig(t *testing.T) {
	for _, flow := range []string{vless.XTS, vless.XTS + "-udp443"} {
		out := &conf.VLessOutboundConfig{
			Address:    conf.Address{Address: net.ParseAddress("example.com")},
			Port:       443,
			Id:         "27848739-7e62-4138-9fd3-098a63964b6b",
			Flow:       flow,
			Encryption: "none",
			Multiplex: &conf.MultiplexConfig{
				MaxInnerConns: 4,
				Plux:          &conf.PluxConfig{Connections: 3},
			},
		}
		msg, err := out.Build()
		if err != nil {
			t.Fatalf("flow %s: %v", flow, err)
		}
		cfg, ok := msg.(*outbound.Config)
		if !ok {
			t.Fatalf("unexpected type %T", msg)
		}
		if cfg.Multiplex == nil || cfg.Multiplex.Plux == nil {
			t.Fatalf("flow %s missing normalized multiplex: %+v", flow, cfg.Multiplex)
		}
		if cfg.Multiplex.Plux.Connections != 3 {
			t.Fatalf("flow %s multiplex fields: %+v", flow, cfg.Multiplex)
		}
		instance, err := cfg.Vnext.User.Account.GetInstance()
		if err != nil {
			t.Fatalf("flow %s account: %v", flow, err)
		}
		account, ok := instance.(*vless.Account)
		if !ok {
			t.Fatalf("flow %s account type %T", flow, instance)
		}
		if account.Flow != flow {
			t.Fatalf("flow = %q, want %q", account.Flow, flow)
		}
	}
}

func TestNormalizeForFlowXTSMaterializesDefaults(t *testing.T) {
	m, err := vless.NormalizeForFlow(nil, vless.XTS)
	if err != nil {
		t.Fatal(err)
	}
	if m == nil {
		t.Fatal("NormalizeForFlow(nil, XTS) returned nil")
	}
	if m.MaxInnerConns != 128 || m.XudpMaxInnerConns != 128 || m.MaxReuseTimes != 1024 || m.XudpMaxReuseTimes != 1024 || m.XudpProxyUDP443 != "reject" {
		t.Fatalf("unexpected XTS mux defaults: %+v", m)
	}
	if m.Plux == nil {
		t.Fatalf("XTS defaults missing plux: %+v", m)
	}
	if !m.PluxEnabled() || m.Plux.GetConnections() != vless.DefaultPluxConnections || m.Plux.GetDedupWindow() != vless.DefaultPluxDedupWindow || m.Plux.GetQueuePackets() != vless.DefaultPluxQueuePackets || m.Plux.GetIdleTimeoutMs() != vless.DefaultPluxIdleTimeoutMs || m.Plux.GetRetryIntervalMs() != vless.DefaultPluxRetryIntervalMs || m.Plux.GetMaxPacketBytes() != vless.DefaultPluxMaxPacketBytes {
		t.Fatalf("unexpected XTS plux defaults: %+v", m.Plux)
	}

	disabled := false
	original := &vless.Multiplex{
		MaxInnerConns: 4,
		Plux: &vless.Plux{
			Enabled:         &disabled,
			Connections:     4,
			DedupWindow:     32,
			QueuePackets:    16,
			IdleTimeoutMs:   2000,
			RetryIntervalMs: 100,
			MaxPacketBytes:  2048,
		},
	}
	normalized, err := vless.NormalizeForFlow(original, vless.XTS)
	if err != nil {
		t.Fatal(err)
	}
	if normalized == original {
		t.Fatal("NormalizeForFlow mutated or returned the input config directly")
	}
	if normalized.MaxInnerConns != 4 || normalized.XudpMaxInnerConns != 128 || normalized.MaxReuseTimes != 1024 || normalized.XudpMaxReuseTimes != 1024 {
		t.Fatalf("unexpected materialized XTS pools: %+v", normalized)
	}
	if normalized.Plux == nil || normalized.Plux == original.Plux {
		t.Fatal("NormalizeForFlow did not clone plux config")
	}
	if normalized.Plux.Enabled == nil || *normalized.Plux.Enabled {
		t.Fatalf("explicit plux.enabled=false lost: %+v", normalized.Plux.Enabled)
	}
	if normalized.Plux.GetConnections() != 4 || normalized.Plux.GetDedupWindow() != 32 || normalized.Plux.GetQueuePackets() != 16 || normalized.Plux.GetIdleTimeoutMs() != 2000 || normalized.Plux.GetRetryIntervalMs() != 100 || normalized.Plux.GetMaxPacketBytes() != 2048 {
		t.Fatalf("explicit plux settings lost: %+v", normalized.Plux)
	}
	if original.MaxInnerConns != 4 || original.MaxReuseTimes != 0 || original.XudpProxyUDP443 != "" || original.Plux == nil {
		t.Fatalf("original config mutated: %+v", original)
	}
	if original.Plux.Enabled != &disabled || original.Plux.Connections != 4 {
		t.Fatalf("original nested config mutated: %+v", original.Plux)
	}
}

func TestNormalizeForFlowRejectsInvalidBaseConfig(t *testing.T) {
	invalid := []*vless.Multiplex{
		{MaxInnerConns: -1},
		{XudpMaxInnerConns: -1},
		{MaxReuseTimes: -1},
		{XudpMaxReuseTimes: -1},
		{XudpProxyUDP443: "bogus"},
		{Plux: &vless.Plux{Connections: 9}},
	}
	for _, config := range invalid {
		if _, err := vless.NormalizeForFlow(config, vless.XTS); err == nil {
			t.Fatalf("XTS accepted invalid base config %+v", config)
		}
		if _, err := vless.NormalizeForFlow(config, ""); err == nil {
			t.Fatalf("plain flow accepted invalid base config %+v", config)
		}
	}
}

func TestNormalizeConfigDoesNotMutatePools(t *testing.T) {
	cfg := &vless.Multiplex{MaxInnerConns: 4}
	normalized, err := cfg.NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	if normalized == nil || normalized.MaxReuseTimes != 1024 || normalized.XudpMaxReuseTimes != 1024 {
		t.Fatalf("pool defaults not materialized: %+v", normalized)
	}
	if cfg.MaxReuseTimes != 0 || cfg.XudpMaxReuseTimes != 0 {
		t.Fatalf("NormalizeConfig mutated caller: %+v", cfg)
	}
}

func TestNormalizeForFlowXTSUDP443Policy(t *testing.T) {
	m, err := vless.NormalizeForFlow(nil, vless.XTS+"-udp443")
	if err != nil {
		t.Fatal(err)
	}
	if m.XudpProxyUDP443 != "allow" {
		t.Fatalf("XTS-udp443 default = %q", m.XudpProxyUDP443)
	}
	for _, config := range []*vless.Multiplex{
		{XudpProxyUDP443: "reject"},
		{XudpProxyUDP443: "skip"},
	} {
		normalized, err := vless.NormalizeForFlow(config, vless.XTS+"-udp443")
		if err != nil {
			t.Fatalf("%+v: %v", config, err)
		}
		if normalized.XudpProxyUDP443 != "allow" || normalized == config || config.XudpProxyUDP443 == "allow" {
			t.Fatalf("%+v normalized to %+v", config, normalized)
		}
	}
	if _, err := vless.NormalizeForFlow(&vless.Multiplex{XudpProxyUDP443: "skip"}, vless.XTS); err == nil {
		t.Fatal("XTS accepted skip UDP443 policy")
	}
	m, err = vless.NormalizeForFlow(&vless.Multiplex{XudpProxyUDP443: "allow"}, vless.XTS)
	if err != nil || m.XudpProxyUDP443 != "allow" {
		t.Fatalf("XTS allow = %+v, %v", m, err)
	}
}
