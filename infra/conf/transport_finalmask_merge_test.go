package conf

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/transport/internet/finalmask/merge"
)

func TestMergeMaskConfig(t *testing.T) {
	settings := json.RawMessage(`{"times":2,"delayMs":15,"maxBytes":2048}`)
	built, err := (&Mask{Type: "merge", Settings: &settings}).Build(true)
	if err != nil {
		t.Fatalf("build merge mask: %v", err)
	}
	config, ok := built.(*merge.Config)
	if !ok {
		t.Fatalf("unexpected config type %T", built)
	}
	if config.Times != 2 || config.DelayMs != 15 || config.MaxBytes != 2048 {
		t.Fatalf("unexpected merge config: %+v", config)
	}

	built, err = (&Mask{Type: "merge"}).Build(true)
	if err != nil {
		t.Fatalf("build merge mask with defaults: %v", err)
	}
	config, ok = built.(*merge.Config)
	if !ok {
		t.Fatalf("unexpected config type %T", built)
	}
	if config.Times != 0 || config.DelayMs != 0 || config.MaxBytes != 0 {
		t.Fatalf("unexpected default merge config: %+v", config)
	}
}
