package conf

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/transport/internet/finalmask/turn"
)

func TestTurnMaskBuild(t *testing.T) {
	msg, err := (&Turn{
		Servers:       []string{"turn:example.com", "1.2.3.4:3479"},
		Username:      "u",
		Password:      "p",
		Timeout:       1500,
		Lifetime:      900,
		Idle:          60,
		NoChannelBind: true,
	}).Build()
	if err != nil {
		t.Fatal(err)
	}
	cfg, ok := msg.(*turn.Config)
	if !ok {
		t.Fatalf("unexpected type %T", msg)
	}
	if len(cfg.Servers) != 2 || cfg.Servers[0] != "example.com:3478" || cfg.Servers[1] != "1.2.3.4:3479" {
		t.Fatalf("unexpected servers %v", cfg.Servers)
	}
	if cfg.Username != "u" || cfg.Password != "p" || cfg.Timeout != 1500 || cfg.Lifetime != 900 || cfg.Idle != 60 || !cfg.DisableChannelBind {
		t.Fatalf("unexpected config %+v", cfg)
	}

	for _, bad := range []*Turn{
		{},
		{Servers: []string{"example.com:3478"}},
		{Servers: []string{"example.com:3478"}, Username: "u"},
		{Servers: []string{"stun:example.com:3478"}, Username: "u", Password: "p"},
		{Servers: []string{"turns:example.com:5349"}, Username: "u", Password: "p"},
		{Servers: []string{"example.com:3478?transport=tcp"}, Username: "u", Password: "p"},
	} {
		if _, err := bad.Build(); err == nil {
			t.Fatalf("expected error for %+v", bad)
		}
	}
}

func TestTurnMaskFromJSON(t *testing.T) {
	raw := []byte(`{

		"finalmask": {
			"udp": [
				{"type": "turn", "settings": {"servers": ["turn.example.com:3478"], "username": "u", "password": "p", "timeout": 2000}}
			]
		}
	}`)
	var sc StreamConfig
	if err := json.Unmarshal(raw, &sc); err != nil {
		t.Fatal(err)
	}
	built, err := sc.Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(built.Udpmasks) != 1 {
		t.Fatalf("got %d masks", len(built.Udpmasks))
	}
	inst, err := built.Udpmasks[0].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	cfg, ok := inst.(*turn.Config)
	if !ok {
		t.Fatalf("unexpected type %T", inst)
	}
	if cfg.GetTimeout() != 2000 || cfg.GetUsername() != "u" {
		t.Fatalf("unexpected config %+v", cfg)
	}
}
