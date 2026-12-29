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

func TestVLessOutboundVlessRoute(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  string
	}{
		{`"id":"example-user"`, "83f813e8-1b93-5c42-a9a0-b5e49d98fabb"},
		{`"id":"example-user","vlessRoute":4660`, "83f813e8-1b93-1234-a9a0-b5e49d98fabb"},
		{`"id":"example-user","vlessRoute":0`, "83f813e8-1b93-0000-a9a0-b5e49d98fabb"},
		{`"id":"27848739-7e62-4138-9fd3-098a63964b6b","vlessRoute":65535`, "27848739-7e62-ffff-9fd3-098a63964b6b"},
	} {
		var c VLessOutboundConfig
		input := `{"address":"example.com","port":443,"encryption":"none",` + tc.input + `}`
		if err := json.Unmarshal([]byte(input), &c); err != nil {
			t.Fatal(err)
		}
		msg, err := c.Build()
		if err != nil {
			t.Fatal(err)
		}
		account, err := msg.(*outbound.Config).Vnext.User.Account.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if got := account.(*vless.Account).Id; got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.input, got, tc.want)
		}
	}

	for _, input := range []string{`{"vlessRoute":-1}`, `{"vlessRoute":65536}`} {
		if err := json.Unmarshal([]byte(input), new(VLessOutboundConfig)); err == nil {
			t.Errorf("accepted out-of-range route: %s", input)
		}
	}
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
