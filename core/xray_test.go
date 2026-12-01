package core_test

import (
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/localdns"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	. "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
)

func TestXrayDefaultDNS(t *testing.T) {
	instance, err := New(&Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if _, ok := instance.DNS().(*localdns.Client); !ok {
		t.Fatalf("default DNS client = %T", instance.DNS())
	}
}

func TestXrayEmptyDNSWithoutDispatcher(t *testing.T) {
	instance, err := New(&Config{
		App: []interface{}{
			&appdns.Config{},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if _, ok := instance.DNS().(*appdns.DNS); !ok {
		t.Fatalf("configured DNS client = %T", instance.DNS())
	}
}

func TestXrayClose(t *testing.T) {
	port := tcp.PickPort()

	userID := uuid.New()
	config := &Config{
		App: []interface{}{
			&dispatcher.Config{},
			&proxyman.InboundConfig{},
			&proxyman.OutboundConfig{},
		},
		Inbound: []*InboundHandlerConfig{
			{
				ReceiverSettings: &proxyman.ReceiverConfig{
					PortList: &net.PortList{
						Range: []*net.PortRange{net.SinglePortRange(port)},
					},
					Listen: net.NewIPOrDomain(net.LocalHostIP),
				},
				ProxySettings: &dokodemo.Config{
					RewriteAddress:  net.NewIPOrDomain(net.LocalHostIP),
					RewritePort:     uint32(0),
					AllowedNetworks: []net.Network{net.Network_TCP},
				},
			},
		},
		Outbound: []*OutboundHandlerConfig{
			{
				ProxySettings: &outbound.Config{
					Receiver: &protocol.ServerEndpoint{
						Address: net.NewIPOrDomain(net.LocalHostIP),
						Port:    uint32(0),
						User: &protocol.User{
							Account: &vmess.Account{
								Id: userID.String(),
							},
						},
					},
				},
			},
		},
	}

	server, err := New(config)
	common.Must(err)
	common.Must(server.Start())
	server.Close()
}

func TestXrayConfigNotMutatedOnNew(t *testing.T) {
	port := tcp.PickPort()
	sockCfg := &internet.SocketConfig{
		Tproxy:                     internet.SocketConfig_Off,
		ReceiveOriginalDestAddress: false,
	}
	config := &Config{
		App: []interface{}{
			&dispatcher.Config{},
			&proxyman.InboundConfig{},
			&proxyman.OutboundConfig{},
		},
		Inbound: []*InboundHandlerConfig{
			{
				ReceiverSettings: &proxyman.ReceiverConfig{
					PortList: &net.PortList{
						Range: []*net.PortRange{net.SinglePortRange(port)},
					},
					Listen:                     net.NewIPOrDomain(net.LocalHostIP),
					ReceiveOriginalDestination: true,
					StreamSettings: &internet.StreamConfig{
						SocketSettings: sockCfg,
					},
				},
				ProxySettings: &dokodemo.Config{
					RewriteAddress:  net.NewIPOrDomain(net.LocalHostIP),
					RewritePort:     uint32(0),
					AllowedNetworks: []net.Network{net.Network_TCP},
				},
			},
		},
	}

	s1, err := New(config)
	common.Must(err)
	s1.Close()

	s2, err := New(config)
	common.Must(err)
	s2.Close()

	if sockCfg.Tproxy != internet.SocketConfig_Off {
		t.Fatalf("caller SocketConfig.Tproxy mutated: got %v, want Off", sockCfg.Tproxy)
	}
	if sockCfg.ReceiveOriginalDestAddress {
		t.Fatal("caller SocketConfig.ReceiveOriginalDestAddress mutated to true")
	}
}
