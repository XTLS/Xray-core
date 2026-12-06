package conf_test

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/http"
)

func TestHTTPServerConfig(t *testing.T) {
	creator := func() Buildable {
		return new(HTTPServerConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"accounts": [
					{
						"user": "my-username",
						"pass": "my-password"
					}
				],
				"allowTransparent": true,
				"userLevel": 1
			}`,
			Parser: loadJSON(creator),
			Output: &http.ServerConfig{
				Accounts: map[string]string{
					"my-username": "my-password",
				},
				AllowTransparent: true,
				UserLevel:        1,
			},
		},
	})
}

func TestHTTPClientConfig(t *testing.T) {
	creator := func() Buildable {
		return new(HTTPClientConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"address": "127.0.0.1",
				"port": 8080,
				"connectUdpBind": true
			}`,
			Parser: loadJSON(creator),
			Output: &http.ClientConfig{
				Server: &protocol.ServerEndpoint{
					Address: &net.IPOrDomain{
						Address: &net.IPOrDomain_Ip{
							Ip: []byte{127, 0, 0, 1},
						},
					},
					Port: 8080,
				},
				Header:         []*http.Header{},
				ConnectUdpBind: true,
			},
		},
	})
}
