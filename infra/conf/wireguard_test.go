package conf_test

import (
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/wireguard"
)

func TestWireGuardInterfaceName(t *testing.T) {
	build := func(name string) (*wireguard.DeviceConfig, error) {
		c := &WireGuardConfig{
			IsClient:      true,
			SecretKey:     "uJv5tZMDltsiYEn+kUwb0Ll/CXWhMkaSCWWhfPEZM3A=",
			InterfaceName: name,
		}
		m, err := c.Build()
		if err != nil {
			return nil, err
		}
		return m.(*wireguard.DeviceConfig), nil
	}

	for _, name := range []string{"", "wg-de", "xray_wg.1", "fifteen-bytes15"} {
		c, err := build(name)
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if c.InterfaceName != name {
			t.Fatalf("%q: got %q", name, c.InterfaceName)
		}
	}

	for _, name := range []string{"sixteen-bytes-16", ".", "..", "wg/0", "wg:0", "wg%d", "wg 0", "wg\t0"} {
		if _, err := build(name); err == nil {
			t.Fatalf("%q: expected an error", name)
		}
	}
}
