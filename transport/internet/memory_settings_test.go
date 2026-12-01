package internet_test

import (
	"testing"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestStreamConfigSecuritySelection(t *testing.T) {
	tlsCfg := &tls.Config{ServerName: "sni.example"}
	realityCfg := &reality.Config{Dest: "example.com:443"}

	t.Run("selects matching type when another precedes it", func(t *testing.T) {
		sc := &internet.StreamConfig{
			SecurityType:     "tls",
			SecuritySettings: []interface{}{realityCfg, tlsCfg},
		}
		mss, err := internet.ToMemoryStreamConfig(sc)
		if err != nil {
			t.Fatalf("ToMemoryStreamConfig failed: %v", err)
		}
		got, ok := mss.SecuritySettings.(*tls.Config)
		if !ok || got.ServerName != "sni.example" {
			t.Fatalf("got %#v, want *tls.Config with ServerName sni.example", mss.SecuritySettings)
		}
	})

	t.Run("errors on type mismatch", func(t *testing.T) {
		sc := &internet.StreamConfig{
			SecurityType:     "tls",
			SecuritySettings: []interface{}{realityCfg},
		}
		if _, err := internet.ToMemoryStreamConfig(sc); err == nil {
			t.Fatal("expected error for mismatched security settings, got nil")
		}
	})

	t.Run("skips nil entries before matching type", func(t *testing.T) {
		sc := &internet.StreamConfig{
			SecurityType:     "tls",
			SecuritySettings: []interface{}{nil, tlsCfg},
		}
		mss, err := internet.ToMemoryStreamConfig(sc)
		if err != nil {
			t.Fatalf("ToMemoryStreamConfig failed: %v", err)
		}
		if got, ok := mss.SecuritySettings.(*tls.Config); !ok || got.ServerName != "sni.example" {
			t.Fatalf("got %#v, want *tls.Config", mss.SecuritySettings)
		}
	})

	t.Run("errors when only nil or typed nil provided", func(t *testing.T) {
		for _, settings := range [][]interface{}{{nil}, {(*tls.Config)(nil)}} {
			sc := &internet.StreamConfig{
				SecurityType:     "tls",
				SecuritySettings: settings,
			}
			if _, err := internet.ToMemoryStreamConfig(sc); err == nil {
				t.Fatalf("expected error for %#v, got nil", settings)
			}
		}
	})
}
