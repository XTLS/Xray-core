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

func TestMultiplexSwitchPluxDefaults(t *testing.T) {
	m := parseMultiplex(t, `{"switch":{"timeoutMs":0},"plux":{}}`)
	if m == nil || m.Switch == nil || m.Plux == nil {
		t.Fatalf("switch/plux not materialized: %+v", m)
	}
	if m.Switch.AfterBytes == nil || *m.Switch.AfterBytes != vless.DefaultSwitchAfterBytes {
		t.Fatalf("afterBytes default = %v", m.Switch.AfterBytes)
	}
	if m.Switch.AfterDelayMs == nil || *m.Switch.AfterDelayMs != vless.DefaultSwitchAfterDelayMs {
		t.Fatalf("afterDelayMs default = %v", m.Switch.AfterDelayMs)
	}
	if m.Switch.TimeoutMs != vless.DefaultSwitchTimeoutMs || m.Switch.MaxPendingBytes != vless.DefaultSwitchMaxPending {
		t.Fatalf("switch defaults: %+v", m.Switch)
	}
	if m.Switch.Enabled != nil || m.Switch.Fallback {
		t.Fatalf("unexpected switch flags: %+v", m.Switch)
	}
	if m.Plux.Enabled != nil || m.Plux.Connections != vless.DefaultPluxConnections ||
		m.Plux.DedupWindow != vless.DefaultPluxDedupWindow || m.Plux.QueuePackets != vless.DefaultPluxQueuePackets ||
		m.Plux.IdleTimeoutMs != vless.DefaultPluxIdleTimeoutMs || m.Plux.RetryIntervalMs != vless.DefaultPluxRetryIntervalMs ||
		m.Plux.MaxPacketBytes != vless.DefaultPluxMaxPacketBytes {
		t.Fatalf("plux defaults: %+v", m.Plux)
	}
	if !m.SwitchEnabled() || !m.PluxEnabled() {
		t.Fatal("switch/plux should be enabled when explicitly present")
	}
}

func TestMultiplexSwitchExplicitZeroAndDisable(t *testing.T) {
	m := parseMultiplex(t, `{
		"switch":{"enabled":false,"afterBytes":0,"afterDelayMs":0,"timeoutMs":250,"maxPendingBytes":4096,"fallback":true},
		"plux":{"enabled":false,"connections":4,"dedupWindow":128,"queuePackets":16,
			"idleTimeoutMs":1500,"retryIntervalMs":75,"maxPacketBytes":1024}
	}`)
	if m == nil || m.Switch == nil || m.Plux == nil {
		t.Fatal("nil config")
	}
	s := m.Switch
	if s.Enabled == nil || *s.Enabled || !s.Fallback || s.TimeoutMs != 250 || s.MaxPendingBytes != 4096 {
		t.Fatalf("switch fields: %+v", s)
	}
	if s.AfterBytes == nil || *s.AfterBytes != 0 || s.AfterDelayMs == nil || *s.AfterDelayMs != 0 {
		t.Fatalf("explicit zeros lost: bytes=%v delay=%v", s.AfterBytes, s.AfterDelayMs)
	}
	if m.SwitchEnabled() || m.PluxEnabled() {
		t.Fatal("disabled switch/plux reported enabled")
	}
	p := m.Plux
	if p.Enabled == nil || *p.Enabled || p.Connections != 4 || p.DedupWindow != 128 ||
		p.QueuePackets != 16 || p.IdleTimeoutMs != 1500 || p.RetryIntervalMs != 75 || p.MaxPacketBytes != 1024 {
		t.Fatalf("plux fields: %+v", p)
	}
}

func TestMultiplexSwitchPluxBounds(t *testing.T) {
	bad := []string{
		`{"switch":{"afterBytes":1073741825}}`,
		`{"switch":{"afterDelayMs":3600001}}`,
		`{"switch":{"timeoutMs":99}}`,
		`{"switch":{"timeoutMs":60001}}`,
		`{"switch":{"maxPendingBytes":67108865}}`,
		`{"plux":{"connections":9}}`,
		`{"plux":{"dedupWindow":4097}}`,
		`{"plux":{"queuePackets":1025}}`,
		`{"plux":{"idleTimeoutMs":3600001}}`,
		`{"plux":{"retryIntervalMs":60001}}`,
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
	if m := parseMultiplex(t, `{"switch":{}}`); m == nil || m.Switch == nil || m.Plux != nil {
		t.Fatalf("switch-only multiplex = %+v", m)
	}
	if m := parseMultiplex(t, `{"plux":{}}`); m == nil || m.Plux == nil || m.Switch != nil {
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
				Switch:        &conf.SwitchConfig{AfterBytes: uint32PtrConf(1)},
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
		if cfg.Multiplex == nil || cfg.Multiplex.Switch == nil || cfg.Multiplex.Plux == nil {
			t.Fatalf("flow %s missing normalized multiplex: %+v", flow, cfg.Multiplex)
		}
		if *cfg.Multiplex.Switch.AfterBytes != 1 || cfg.Multiplex.Plux.Connections != 3 {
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

func uint32PtrConf(v uint32) *uint32 { return &v }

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
	if m.Switch == nil || m.Plux == nil {
		t.Fatalf("XTS defaults missing switch/plux: %+v", m)
	}
	if !m.SwitchEnabled() || m.Switch.GetAfterBytes() != vless.DefaultSwitchAfterBytes || m.Switch.GetAfterDelayMs() != vless.DefaultSwitchAfterDelayMs || m.Switch.GetTimeoutMs() != vless.DefaultSwitchTimeoutMs || m.Switch.GetMaxPendingBytes() != vless.DefaultSwitchMaxPending || m.Switch.GetFallback() {
		t.Fatalf("unexpected XTS switch defaults: %+v", m.Switch)
	}
	if !m.PluxEnabled() || m.Plux.GetConnections() != vless.DefaultPluxConnections || m.Plux.GetDedupWindow() != vless.DefaultPluxDedupWindow || m.Plux.GetQueuePackets() != vless.DefaultPluxQueuePackets || m.Plux.GetIdleTimeoutMs() != vless.DefaultPluxIdleTimeoutMs || m.Plux.GetRetryIntervalMs() != vless.DefaultPluxRetryIntervalMs || m.Plux.GetMaxPacketBytes() != vless.DefaultPluxMaxPacketBytes {
		t.Fatalf("unexpected XTS plux defaults: %+v", m.Plux)
	}

	disabled := false
	zero := uint32(0)
	original := &vless.Multiplex{
		MaxInnerConns: 4,
		Switch: &vless.Switch{
			Enabled:         &disabled,
			AfterBytes:      &zero,
			AfterDelayMs:    &zero,
			TimeoutMs:       250,
			MaxPendingBytes: 2048,
			Fallback:        true,
		},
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
	if normalized.Switch == nil || normalized.Plux == nil || normalized.Switch == original.Switch || normalized.Plux == original.Plux {
		t.Fatal("NormalizeForFlow did not clone switch/plux config")
	}
	if normalized.Switch.Enabled == nil || *normalized.Switch.Enabled {
		t.Fatalf("explicit switch.enabled=false lost: %+v", normalized.Switch.Enabled)
	}
	if normalized.Switch.GetAfterBytes() != 0 || normalized.Switch.GetAfterDelayMs() != 0 {
		t.Fatalf("explicit zero triggers lost: %+v", normalized.Switch)
	}
	if normalized.Switch.GetTimeoutMs() != 250 || normalized.Switch.GetMaxPendingBytes() != 2048 || normalized.Switch.Fallback != true {
		t.Fatalf("explicit switch settings lost: %+v", normalized.Switch)
	}
	if normalized.Plux.GetConnections() != 4 || normalized.Plux.GetDedupWindow() != 32 || normalized.Plux.GetQueuePackets() != 16 || normalized.Plux.GetIdleTimeoutMs() != 2000 || normalized.Plux.GetRetryIntervalMs() != 100 || normalized.Plux.GetMaxPacketBytes() != 2048 {
		t.Fatalf("explicit plux settings lost: %+v", normalized.Plux)
	}
	if original.MaxInnerConns != 4 || original.MaxReuseTimes != 0 || original.XudpProxyUDP443 != "" || original.Switch == nil || original.Plux == nil {
		t.Fatalf("original config mutated: %+v", original)
	}
	if original.Switch.Enabled != &disabled || original.Switch.Fallback != true || original.Plux.Connections != 4 {
		t.Fatalf("original nested config mutated: %+v %+v", original.Switch, original.Plux)
	}
}

func TestNormalizeForFlowRejectsInvalidBaseConfig(t *testing.T) {
	invalid := []*vless.Multiplex{
		{MaxInnerConns: -1},
		{XudpMaxInnerConns: -1},
		{MaxReuseTimes: -1},
		{XudpMaxReuseTimes: -1},
		{XudpProxyUDP443: "bogus"},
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
