package conf_test

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/tsubasa"
)

func TestTsubasaClientConfig(t *testing.T) {
	creator := func() Buildable {
		return new(TsubasaClientConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input:  `{"address": "192.0.2.1", "port": 15300, "password": "secret"}`,
			Parser: loadJSON(creator),
			Output: &tsubasa.ClientConfig{
				Server: &protocol.ServerEndpoint{
					Address: net.NewIPOrDomain(net.ParseAddress("192.0.2.1")),
					Port:    15300,
					User:    &protocol.User{Account: serial.ToTypedMessage(&tsubasa.Account{Password: "secret"})},
				},
			},
		},
		{
			Input: `{
				"address": "example.com", "port": 443, "password": "secret", "level": 1, "email": "love@xray.com",
				"look": "quic", "serverName": "www.example.com", "mtu": 1400, "maxRate": "80 mbps"
			}`,
			Parser: loadJSON(creator),
			Output: &tsubasa.ClientConfig{
				Server: &protocol.ServerEndpoint{
					Address: net.NewIPOrDomain(net.ParseAddress("example.com")),
					Port:    443,
					User:    &protocol.User{Level: 1, Email: "love@xray.com", Account: serial.ToTypedMessage(&tsubasa.Account{Password: "secret"})},
				},
				Look:       tsubasa.Look_Quic,
				ServerName: "www.example.com",
				Mtu:        1400,
				MaxRate:    10_000_000,
			},
		},
	})

	for input, want := range map[string]string{
		`{"port": 15300, "password": "secret"}`:                                               `"address"`,
		`{"address": "192.0.2.1", "password": "secret"}`:                                      `"port"`,
		`{"address": "192.0.2.1", "port": 15300}`:                                             `"password"`,
		`{"address": "192.0.2.1", "port": 15300, "password": "secret", "look": "tcp"}`:        `"look"`,
		`{"address": "192.0.2.1", "port": 15300, "password": "secret", "look": "quic"}`:       `"serverName"`,
		`{"address": "192.0.2.1", "port": 15300, "password": "secret", "mtu": 9000}`:          `"mtu"`,
		`{"address": "192.0.2.1", "port": 15300, "password": "secret", "maxRate": "1 apple"}`: `"maxRate"`,
	} {
		if _, err := loadJSON(creator)(input); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", input, err)
		}
	}
}

func TestTsubasaServerConfig(t *testing.T) {
	creator := func() Buildable {
		return new(TsubasaServerConfig)
	}
	account := func(password string) *serial.TypedMessage {
		return serial.ToTypedMessage(&tsubasa.Account{Password: password})
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"users": [{"password": "one", "email": "love@xray.com"}, {"password": "two", "level": 1}],
				"mtu": 1400, "maxRate": "80 mbps", "site": "www.example.com:443"
			}`,
			Parser: loadJSON(creator),
			Output: &tsubasa.ServerConfig{
				Users:   []*protocol.User{{Email: "love@xray.com", Account: account("one")}, {Level: 1, Account: account("two")}},
				Mtu:     1400,
				MaxRate: 10_000_000,
				Site:    "www.example.com:443",
			},
		},
		{
			Input:  `{"clients": [{"password": "one"}]}`,
			Parser: loadJSON(creator),
			Output: &tsubasa.ServerConfig{Users: []*protocol.User{{Account: account("one")}}},
		},
	})

	for input, want := range map[string]string{
		`{"users": [{"email": "love@xray.com"}]}`:               `"password"`,
		`{"users": [{"password": "one"}, {"password": "one"}]}`: `"password"`,
		`{"site": "www.example.com"}`:                           `"site"`,
		`{"mtu": 100}`:                                          `"mtu"`,
	} {
		if _, err := loadJSON(creator)(input); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", input, err)
		}
	}
}
