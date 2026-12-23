package scenarios

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

// A client holding a 0-RTT ticket the server no longer has (it expired there, or the
// server restarted) must not lose the request: it is sent again with a full handshake.
func TestVlessEncryptionStaleTicket(t *testing.T) {
	t.Run("plain", func(t *testing.T) { testVlessEncryptionStaleTicket(t, "") })
	t.Run("vision", func(t *testing.T) { testVlessEncryptionStaleTicket(t, vless.XRV) })
}

func testVlessEncryptionStaleTicket(t *testing.T, flow string) {
	tcpServer := tcp.Server{MsgProcessor: xor}
	dest, err := tcpServer.Start()
	common.Must(err)
	defer tcpServer.Close()

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	common.Must(err)
	userID := protocol.NewID(uuid.New())
	serverPort := pickPort(t)
	// A fresh value per start: starting a server adds the default apps to its config.
	serverConfig := func() *core.Config {
		return &core.Config{
			App: []*serial.TypedMessage{
				serial.ToTypedMessage(&log.Config{ErrorLogLevel: clog.Severity_Debug, ErrorLogType: log.LogType_Console}),
			},
			Inbound: []*core.InboundHandlerConfig{{
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(serverPort)}},
					Listen:   net.NewIPOrDomain(net.LocalHostIP),
				}),
				ProxySettings: serial.ToTypedMessage(&inbound.Config{
					Users:       []*protocol.User{{Account: serial.ToTypedMessage(&vless.Account{Id: userID.String(), Flow: flow})}},
					Decryption:  base64.RawURLEncoding.EncodeToString(key.Bytes()),
					SecondsFrom: 600,
				}),
			}},
			Outbound: []*core.OutboundHandlerConfig{{
				ProxySettings: serial.ToTypedMessage(&freedom.Config{
					Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
				}),
			}},
		}
	}
	clientPort := pickPort(t)
	clientConfig := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&log.Config{ErrorLogLevel: clog.Severity_Debug, ErrorLogType: log.LogType_Console}),
		},
		Inbound: []*core.InboundHandlerConfig{{
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(clientPort)}},
				Listen:   net.NewIPOrDomain(net.LocalHostIP),
			}),
			ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
				RewriteAddress:  net.NewIPOrDomain(dest.Address),
				RewritePort:     uint32(dest.Port),
				AllowedNetworks: []net.Network{net.Network_TCP},
			}),
		}},
		Outbound: []*core.OutboundHandlerConfig{{
			ProxySettings: serial.ToTypedMessage(&outbound.Config{
				Vnext: &protocol.ServerEndpoint{
					Address: net.NewIPOrDomain(net.LocalHostIP),
					Port:    uint32(serverPort),
					User: &protocol.User{Account: serial.ToTypedMessage(&vless.Account{
						Id:         userID.String(),
						Flow:       flow,
						Encryption: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
						Seconds:    1,
					})},
				},
			}),
		}},
	}

	server, err := InitializeServerConfig(serverConfig())
	common.Must(err)
	client, err := InitializeServerConfig(clientConfig)
	common.Must(err)
	defer CloseServer(client)

	// The first request makes a full handshake and leaves the client a ticket; the
	// second one uses it.
	for i := range 2 {
		if err := testTCPConn(clientPort, 1024, time.Second*10)(); err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
	}

	// A new server holds none of the old server's tickets.
	CloseServer(server)
	server, err = InitializeServerConfig(serverConfig())
	common.Must(err)
	defer CloseServer(server)

	if err := testTCPConn(clientPort, 1024, time.Second*10)(); err != nil {
		t.Fatalf("the request on a stale ticket was lost: %v", err)
	}
	if err := testTCPConn(clientPort, 1024, time.Second*10)(); err != nil {
		t.Fatalf("the request after it: %v", err)
	}
}
