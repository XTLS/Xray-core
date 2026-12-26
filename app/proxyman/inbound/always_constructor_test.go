package inbound

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/ebpf"
	"google.golang.org/protobuf/proto"
)

type constructorProxy struct {
	proxy.Inbound
	closed int
}

func (*constructorProxy) Network() []net.Network { return []net.Network{net.Network_UDP} }
func (p *constructorProxy) Close() error {
	p.closed++
	return nil
}

func TestConstructorRollback(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*proxyman.ReceiverConfig)
		want string
	}{
		{"listener validation", func(c *proxyman.ReceiverConfig) {
			c.Listen = net.NewIPOrDomain(net.DomainAddress("invalid.example"))
		}, "domain address is not allowed"},
		{"ebpf validation", func(c *proxyman.ReceiverConfig) {
			c.StreamSettings = &internet.StreamConfig{SocketSettings: &internet.SocketConfig{
				Tproxy: internet.SocketConfig_EBPF, Mark: int32(ebpf.Mark),
			}}
		}, "reserves socket mark"},
		{"success", func(*proxyman.ReceiverConfig) {}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := &proxyman.ReceiverConfig{
				Listen:   net.NewIPOrDomain(net.AnyIP),
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(12345)}},
			}
			tt.edit(config)
			p := new(constructorProxy)
			var proxyCtx context.Context
			h, err := NewAlwaysOnInboundHandler(t.Context(), "", config, nil, nil, nil, nil,
				func(ctx context.Context, _ *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
					proxyCtx = ctx
					return p, nil, nil
				})
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("constructor error = %v, want %q", err, tt.want)
				}
				if p.closed != 1 || proxyCtx.Err() == nil {
					t.Fatalf("rollback: proxy closes = %d, context error = %v", p.closed, proxyCtx.Err())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if p.closed != 0 || proxyCtx.Err() != nil {
				t.Fatal("successful construction rolled back proxy ownership")
			}
			if err := h.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
