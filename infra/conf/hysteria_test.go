package conf_test

import (
	"encoding/json"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
)

// Without an address the outbound passed -test and then panicked on the first
// connection (https://github.com/XTLS/Xray-core/issues/7557).
func TestHysteriaOutboundNeedsAnAddress(t *testing.T) {
	for input, ok := range map[string]bool{
		`{"version": 2, "port": 443}`:                           false,
		`{"version": 2, "address": "example.com", "port": 443}`: true,
	} {
		config := new(HysteriaClientConfig)
		if err := json.Unmarshal([]byte(input), config); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Build(); (err == nil) != ok {
			t.Errorf("%s: error = %v, want ok = %v", input, err, ok)
		}
	}
}
