package conf

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask/realm"
)

func TestRealmConfigBuild(t *testing.T) {
	var cfg Realm
	if err := json.Unmarshal([]byte(`{
		"url": "realm://token@example.com:8443/my-realm?stun=stun.example.com:3478&lport=4433",
		"stunServers": ["stun1.example.com:3478", "stun2.example.com"],
		"ipMode": " V4 ",
		"insecure": true,
		"stunTimeout": "4s",
		"punchTimeout": 3,
		"heartbeatInterval": "1m30s",
		"portMapping": {"enabled": true, "timeout": 10, "lifetime": "10m"}
	}`), &cfg); err != nil {
		t.Fatal(err)
	}
	msg, err := cfg.Build()
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(*realm.Config)
	if got.Url != cfg.Url {
		t.Errorf("Url = %q", got.Url)
	}
	if len(got.StunServers) != 2 || got.StunServers[0] != "stun1.example.com:3478" || got.StunServers[1] != "stun2.example.com" {
		t.Errorf("StunServers = %v", got.StunServers)
	}
	if got.IpMode != "v4" {
		t.Errorf("IpMode = %q", got.IpMode)
	}
	if !got.Insecure {
		t.Error("Insecure = false")
	}
	if got.StunTimeout != int64(4*time.Second) || got.PunchTimeout != int64(3*time.Second) || got.HeartbeatInterval != int64(90*time.Second) {
		t.Errorf("durations = %d %d %d", got.StunTimeout, got.PunchTimeout, got.HeartbeatInterval)
	}
	if got.PortMapping == nil {
		t.Fatal("PortMapping = nil")
	}
	if !got.PortMapping.Enabled || got.PortMapping.Timeout != int64(10*time.Second) || got.PortMapping.Lifetime != int64(10*time.Minute) {
		t.Errorf("PortMapping = %+v", got.PortMapping)
	}
}

func TestRealmConfigDefaults(t *testing.T) {
	cfg := Realm{Url: "realm+http://token@example.com/my-realm"}
	msg, err := cfg.Build()
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(*realm.Config)
	if got.IpMode != "dual" {
		t.Errorf("IpMode = %q, want dual", got.IpMode)
	}
	if len(got.StunServers) != 0 {
		t.Errorf("StunServers = %v", got.StunServers)
	}
	if got.PortMapping != nil || got.TlsConfig != nil || got.Insecure {
		t.Errorf("unexpected optional fields: %+v", got)
	}
	if got.StunTimeout != 0 || got.PunchTimeout != 0 || got.HeartbeatInterval != 0 {
		t.Errorf("durations = %d %d %d", got.StunTimeout, got.PunchTimeout, got.HeartbeatInterval)
	}
}

func TestRealmConfigNullPortMapping(t *testing.T) {
	var cfg Realm
	if err := json.Unmarshal([]byte(`{"url":"realm://token@example.com/r","portMapping":null,"stunTimeout":"1s"}`), &cfg); err != nil {
		t.Fatal(err)
	}
	msg, err := cfg.Build()
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(*realm.Config)
	if got.PortMapping != nil {
		t.Errorf("PortMapping = %+v", got.PortMapping)
	}
	if got.StunTimeout != int64(time.Second) {
		t.Errorf("StunTimeout = %d", got.StunTimeout)
	}
}

func TestRealmConfigRejects(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"invalid scheme", `{"url":"https://token@example.com/r"}`, "realm"},
		{"missing token", `{"url":"realm://example.com/r"}`, "realm"},
		{"invalid lport", `{"url":"realm://token@example.com/r?lport=abc"}`, "realm"},
		{"invalid ip mode", `{"url":"realm://token@example.com/r","ipMode":"bogus"}`, `invalid ipMode "bogus"`},
		{"negative stun timeout", `{"url":"realm://token@example.com/r","stunTimeout":-1}`, "must not be negative"},
		{"negative punch timeout string", `{"url":"realm://token@example.com/r","punchTimeout":"-1s"}`, "must not be negative"},
		{"negative heartbeat", `{"url":"realm://token@example.com/r","heartbeatInterval":-1}`, "must not be negative"},
		{"negative port timeout", `{"url":"realm://token@example.com/r","portMapping":{"enabled":true,"timeout":-1}}`, "must not be negative"},
		{"negative port lifetime", `{"url":"realm://token@example.com/r","portMapping":{"enabled":true,"lifetime":"-1m"}}`, "must not be negative"},
		{"bad duration", `{"url":"realm://token@example.com/r","stunTimeout":"soon"}`, "invalid duration"},
		{"overflow duration", `{"url":"realm://token@example.com/r","stunTimeout":1e30}`, "out of range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg Realm
			err := json.Unmarshal([]byte(tt.raw), &cfg)
			if err == nil {
				_, err = cfg.Build()
			}
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestRealmDuration(t *testing.T) {
	tests := []struct {
		raw  string
		want time.Duration
		ok   bool
	}{
		{`null`, 0, true},
		{`0`, 0, true},
		{`1.5`, 1500 * time.Millisecond, true},
		{`"250ms"`, 250 * time.Millisecond, true},
		{`"1h2m3s"`, time.Hour + 2*time.Minute + 3*time.Second, true},
		{`"-2s"`, -2 * time.Second, true},
		{`"9223372036854775807ns"`, time.Duration(math.MaxInt64), true},
		{`9223372037`, 0, false},
		{`1e30`, 0, false},
		{`true`, 0, false},
		{`"1"`, 0, false},
	}
	for _, tt := range tests {
		var d RealmDuration
		err := json.Unmarshal([]byte(tt.raw), &d)
		if tt.ok && err != nil {
			t.Errorf("%s: unexpected error %v", tt.raw, err)
		}
		if !tt.ok && err == nil {
			t.Errorf("%s: expected error", tt.raw)
		}
		if tt.ok && time.Duration(d) != tt.want {
			t.Errorf("%s: got %v, want %v", tt.raw, time.Duration(d), tt.want)
		}
	}
}
