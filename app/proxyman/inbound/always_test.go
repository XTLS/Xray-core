package inbound_test

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/ebpf"
)

func TestEBPFReservedSocketMark(t *testing.T) {
	for _, mark := range []int32{0, 1, int32(ebpf.Mark)} {
		instance, err := core.New(&core.Config{
			App: []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{})},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = instance.Close() })

		config := &core.InboundHandlerConfig{
			Tag: "ebpf-test",
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList:                   &net.PortList{Range: []*net.PortRange{net.SinglePortRange(12345)}},
				Listen:                     net.NewIPOrDomain(net.AnyIP),
				ReceiveOriginalDestination: true,
				StreamSettings: &internet.StreamConfig{
					SocketSettings: &internet.SocketConfig{
						Tproxy: internet.SocketConfig_EBPF,
						Mark:   mark,
						EbpfSettings: &internet.EbpfConfig{
							Interfaces: []string{"lan*"},
						},
					},
				},
			}),
			ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
				AllowedNetworks: []net.Network{net.Network_TCP, net.Network_UDP},
				FollowRedirect:  true,
			}),
		}
		err = core.AddInboundHandler(instance, config)
		if uint32(mark) == ebpf.Mark {
			if err == nil {
				t.Fatal("reserved socket mark was accepted")
			}
			if !strings.Contains(err.Error(), "reserves socket mark") {
				t.Fatalf("reserved socket mark: unexpected error %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("socket mark %d: %v", mark, err)
		}
		if err := instance.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
