package conf

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
)

func TestUserSessionBlocksJSONAndOverride(t *testing.T) {
	var config Config
	if err := json.Unmarshal([]byte(`{"userSessionBlocks":[{"email":"user","untilUnixMs":1797000000000}]}`), &config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	var sessionConfig *dispatcher.Config
	for _, app := range built.App {
		instance, err := app.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if config, ok := instance.(*dispatcher.Config); ok {
			sessionConfig = config
		}
	}
	if sessionConfig == nil || len(sessionConfig.GetUserSessionBlocks()) != 1 {
		t.Fatal("dispatcher configuration missing")
	}
	block := sessionConfig.GetUserSessionBlocks()[0]
	if block.Email != "user" || block.UntilUnixMs != 1797000000000 {
		t.Fatal(block)
	}
	config.Override(&Config{}, "absent")
	if len(config.UserSessionBlocks) != 1 {
		t.Fatal("absent override erased leases")
	}
	config.Override(&Config{UserSessionBlocks: []UserSessionBlockConfig{}}, "empty")
	if len(config.UserSessionBlocks) != 0 {
		t.Fatal("explicit empty override ignored")
	}
}
