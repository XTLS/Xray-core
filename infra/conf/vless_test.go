package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vless/outbound"
)

func TestVLessOutbound(t *testing.T) {
	creator := func() Buildable {
		return new(VLessOutboundConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"address": "example.com",
				"port": 443,
				"id": "27848739-7e62-4138-9fd3-098a63964b6b",
				"flow": "xtls-rprx-vision-udp443",
				"encryption": "none",
				"level": 0
			}`,
			Parser: loadJSON(creator),
			Output: &outbound.Config{
				Vnext: &protocol.ServerEndpoint{
					Address: &net.IPOrDomain{
						Address: &net.IPOrDomain_Domain{
							Domain: "example.com",
						},
					},
					Port: 443,
					User: &protocol.User{
						Account: serial.ToTypedMessage(&vless.Account{
							Id:         "27848739-7e62-4138-9fd3-098a63964b6b",
							Flow:       "xtls-rprx-vision-udp443",
							Encryption: "none",
						}),
						Level: 0,
					},
				},
			},
		},
	})
}

func TestVLessInbound(t *testing.T) {
	creator := func() Buildable {
		return new(VLessInboundConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"clients": [
					{
						"id": "27848739-7e62-4138-9fd3-098a63964b6b",
						"flow": "xtls-rprx-vision",
						"level": 0,
						"email": "love@example.com"
					}
				],
				"decryption": "none",
				"fallbacks": [
					{
						"dest": 80
					},
					{
						"alpn": "h2",
						"dest": "@/dev/shm/domain.socket",
						"xver": 2
					},
					{
						"path": "/innerws",
						"dest": "serve-ws-none"
					}
				]
			}`,
			Parser: loadJSON(creator),
			Output: &inbound.Config{
				Users: []*protocol.User{
					{
						Account: serial.ToTypedMessage(&vless.Account{
							Id:   "27848739-7e62-4138-9fd3-098a63964b6b",
							Flow: "xtls-rprx-vision",
						}),
						Level: 0,
						Email: "love@example.com",
					},
				},
				Decryption: "none",
				Fallbacks: []*inbound.Fallback{
					{
						Alpn: "",
						Path: "",
						Type: "tcp",
						Dest: "localhost:80",
						Xver: 0,
					},
					{
						Alpn: "h2",
						Path: "",
						Type: "unix",
						Dest: "@/dev/shm/domain.socket",
						Xver: 2,
					},
					{
						Alpn: "",
						Path: "/innerws",
						Type: "serve",
						Dest: "serve-ws-none",
						Xver: 0,
					},
				},
			},
		},
	})
}

// A testseed that passes -test but panics at the first Vision write must be
// refused when the config is loaded (https://github.com/XTLS/Xray-core/issues/7560).
func TestVLessRejectsTestseedThatPanics(t *testing.T) {
	user := `{"id": "27848739-7e62-4138-9fd3-098a63964b6b", "flow": "xtls-rprx-vision"`
	outbound := `{"address": "example.com", "port": 443, "id": "27848739-7e62-4138-9fd3-098a63964b6b", "flow": "xtls-rprx-vision", "encryption": "none", "testseed": `
	for _, seed := range []string{"[900, 0, 900, 256]", "[900, 500, 900, 0]", "[900, 500, 0, 256]"} {
		configs := map[string]Buildable{
			`{"decryption": "none", "clients": [` + user + `}], "testseed": ` + seed + `}`: new(VLessInboundConfig),
			`{"decryption": "none", "clients": [` + user + `, "testseed": ` + seed + `}]}`: new(VLessInboundConfig),
			outbound + seed + `}`: new(VLessOutboundConfig),
		}
		for input, config := range configs {
			if err := json.Unmarshal([]byte(input), config); err != nil {
				t.Fatalf("%s: %v", input, err)
			}
			if _, err := config.Build(); err == nil {
				t.Errorf("%s: built without an error", input)
			}
		}
	}
	for _, seed := range []string{"[900, 500, 900, 256]", "[1, 1, 1, 1]", "[]"} {
		config := new(VLessOutboundConfig)
		if err := json.Unmarshal([]byte(outbound+seed+`}`), config); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Build(); err != nil {
			t.Errorf("testseed %s: %v", seed, err)
		}
	}
}
