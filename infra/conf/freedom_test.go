package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
)

func TestFreedomConfig(t *testing.T) {
	creator := func() Buildable {
		return new(FreedomConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"domainStrategy": "AsIs",
				"redirect": "127.0.0.1:3366",
				"userLevel": 1
			}`,
			Parser: loadJSON(creator),
			Output: &freedom.Config{
				DomainStrategy: internet.DomainStrategy_AS_IS,
				DestinationOverride: &freedom.DestinationOverride{
					Server: &protocol.ServerEndpoint{
						Address: &net.IPOrDomain{
							Address: &net.IPOrDomain_Ip{
								Ip: []byte{127, 0, 0, 1},
							},
						},
						Port: 3366,
					},
				},
				UserLevel: 1,
			},
		},
		{
			Input: `{
				"firewall": [{
					"action": "block",
					"network": "tcp,udp",
					"port": "53,443",
					"ip": ["10.0.0.0/8", "2001:db8::/32"],
					"delay": "30-60",
					"logLevel": "debug",
					"reply": {
						"type": "custom",
						"customResponseData": "Y3VzdG9tIHJlc3BvbnNl"
					}
				}, {
					"action": "allow",
					"network": ["udp"]
				}]
			}`,
			Parser: loadJSON(creator),
			Output: &freedom.Config{
				Firewall: []*freedom.FirewallConfig{
					{
						Action:   freedom.RuleAction_Block,
						Networks: []net.Network{net.Network_TCP, net.Network_UDP},
						PortList: &net.PortList{
							Range: []*net.PortRange{
								{From: 53, To: 53},
								{From: 443, To: 443},
							},
						},
						Ip: []*geodata.IPRule{
							{
								Value: &geodata.IPRule_Custom{
									Custom: &geodata.CIDRRule{
										Cidr: &geodata.CIDR{
											Ip:     []byte{10, 0, 0, 0},
											Prefix: 8,
										},
									},
								},
							},
							{
								Value: &geodata.IPRule_Custom{
									Custom: &geodata.CIDRRule{
										Cidr: &geodata.CIDR{
											Ip:     net.ParseAddress("2001:db8::").IP(),
											Prefix: 32,
										},
									},
								},
							},
						},
						Delay:    &freedom.Range{Min: 30, Max: 60},
						LogLevel: log.Severity_Debug.Enum(),
						Reply: &freedom.Reply{
							Type:               "custom",
							CustomResponseData: []byte("custom response"),
						},
					},
					{
						Action:   freedom.RuleAction_Allow,
						Networks: []net.Network{net.Network_UDP},
					},
				},
			},
		},
	})
}

func TestFreedomConfigTurn(t *testing.T) {
	cfg := &FreedomConfig{}
	err := json.Unmarshal([]byte(`{"turn":{"server":"turn.example.com:3478","username":"u","password":"p","realm":"r"}}`), cfg)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cfg.Build()
	if err != nil {
		t.Fatal(err)
	}
	fc := msg.(*freedom.Config)
	if fc.Turn == nil {
		t.Fatal("turn not parsed")
	}
	if fc.Turn.Server != "turn.example.com:3478" || fc.Turn.Username != "u" || fc.Turn.Password != "p" || fc.Turn.Realm != "r" {
		t.Fatalf("unexpected turn config: %+v", fc.Turn)
	}
}

func TestFreedomConfigNoTurn(t *testing.T) {
	cfg := &FreedomConfig{}
	msg, err := cfg.Build()
	if err != nil {
		t.Fatal(err)
	}
	if msg.(*freedom.Config).Turn != nil {
		t.Fatal("turn should stay nil when unset")
	}
}
