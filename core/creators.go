package core

import (
	"context"

	"github.com/xtls/xray-core/app/commander"
	logcommand "github.com/xtls/xray-core/app/log/command"
	observatorycommand "github.com/xtls/xray-core/app/observatory/command"
	proxymancommand "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	routercommand "github.com/xtls/xray-core/app/router/command"
	statscommand "github.com/xtls/xray-core/app/stats/command"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/loopback"
	"github.com/xtls/xray-core/proxy/masque"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/tun"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	vmessinbound "github.com/xtls/xray-core/proxy/vmess/inbound"
	vmessoutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/proxy/wireguard"
	"google.golang.org/protobuf/proto"
)

// Creator decodes configuration into a fresh message from NewConfig and passes it to Build.
type Creator[T, D any] struct {
	NewConfig func() proto.Message
	Build     func(context.Context, proto.Message, D) (T, error)
}

type (
	ProxyInboundCreator   = Creator[proxy.Inbound, *inbound.AlwaysOnInboundHandler]
	ProxyOutboundCreator  = Creator[proxy.Outbound, *outbound.Handler]
	CommandServiceCreator = Creator[commander.Service, commander.Dependencies]
)

// ProxyInbounds maps protobuf message names to inbound creators. Update it before creating instances or handlers.
var ProxyInbounds = map[string]ProxyInboundCreator{
	serial.GetMessageType((*dokodemo.Config)(nil)):                        inboundCreator(dokodemo.New),
	serial.GetMessageType((*http.ServerConfig)(nil)):                      inboundCreator(http.NewServer),
	serial.GetMessageType((*hysteria.ServerConfig)(nil)):                  inboundCreator(hysteria.NewServer),
	serial.GetMessageType((*masque.ServerConfig)(nil)):                    inboundCreator(masque.NewServer),
	serial.GetMessageType((*shadowsocks.ServerConfig)(nil)):               inboundCreator(shadowsocks.NewServer),
	serial.GetMessageType((*shadowsocks_2022.ServerConfig)(nil)):          inboundCreator(shadowsocks_2022.NewServer),
	serial.GetMessageType((*shadowsocks_2022.MultiUserServerConfig)(nil)): inboundCreator(shadowsocks_2022.NewMultiServer),
	serial.GetMessageType((*shadowsocks_2022.RelayServerConfig)(nil)):     inboundCreator(shadowsocks_2022.NewRelayServer),
	serial.GetMessageType((*socks.ServerConfig)(nil)):                     inboundCreator(socks.NewServer),
	serial.GetMessageType((*trojan.ServerConfig)(nil)):                    inboundCreator(trojan.NewServer),
	serial.GetMessageType((*tun.Config)(nil)):                             inboundCreator(tun.New),
	serial.GetMessageType((*vlessinbound.Config)(nil)):                    inboundCreator(vlessinbound.New),
	serial.GetMessageType((*vmessinbound.Config)(nil)):                    inboundCreator(vmessinbound.New),
	serial.GetMessageType((*wireguard.DeviceConfig)(nil)): inboundCreator(func(ctx context.Context, cfg *wireguard.DeviceConfig, parent *inbound.AlwaysOnInboundHandler) (*wireguard.Server, error) {
		if cfg.IsClient {
			return nil, errors.New("WireGuard inbound requires a server configuration")
		}
		return wireguard.NewServer(ctx, cfg, parent)
	}),
}

// ProxyOutbounds maps protobuf message names to outbound creators. Update it before creating instances or handlers.
var ProxyOutbounds = map[string]ProxyOutboundCreator{
	serial.GetMessageType((*dns.Config)(nil)):                    outboundCreator(dns.New),
	serial.GetMessageType((*freedom.Config)(nil)):                outboundCreator(freedom.New),
	serial.GetMessageType((*http.ClientConfig)(nil)):             outboundCreator(http.NewClient),
	serial.GetMessageType((*hysteria.ClientConfig)(nil)):         outboundCreator(hysteria.NewClient),
	serial.GetMessageType((*loopback.Config)(nil)):               outboundCreator(loopback.New),
	serial.GetMessageType((*masque.ClientConfig)(nil)):           outboundCreator(masque.NewClient),
	serial.GetMessageType((*shadowsocks.ClientConfig)(nil)):      outboundCreator(shadowsocks.NewClient),
	serial.GetMessageType((*shadowsocks_2022.ClientConfig)(nil)): outboundCreator(shadowsocks_2022.NewClient),
	serial.GetMessageType((*socks.ClientConfig)(nil)):            outboundCreator(socks.NewClient),
	serial.GetMessageType((*trojan.ClientConfig)(nil)):           outboundCreator(trojan.NewClient),
	serial.GetMessageType((*vlessoutbound.Config)(nil)):          outboundCreator(vlessoutbound.New),
	serial.GetMessageType((*vmessoutbound.Config)(nil)):          outboundCreator(vmessoutbound.New),
	serial.GetMessageType((*wireguard.DeviceConfig)(nil)): outboundCreator(func(ctx context.Context, cfg *wireguard.DeviceConfig, parent *outbound.Handler) (*wireguard.Handler, error) {
		if !cfg.IsClient {
			return nil, errors.New("WireGuard outbound requires a client configuration")
		}
		return wireguard.NewClient(ctx, cfg, parent)
	}),
}

// CommandServices maps protobuf message names to gRPC service creators. Update it before creating instances.
var CommandServices = map[string]CommandServiceCreator{
	serial.GetMessageType((*commander.ReflectionConfig)(nil)): typedCreator(commander.NewReflectionService),
	serial.GetMessageType((*logcommand.Config)(nil)):          typedCreator(logcommand.NewService),
	serial.GetMessageType((*observatorycommand.Config)(nil)):  typedCreator(observatorycommand.NewService),
	serial.GetMessageType((*proxymancommand.Config)(nil)):     typedCreator(proxymancommand.NewService),
	serial.GetMessageType((*routercommand.Config)(nil)):       typedCreator(routercommand.NewService),
	serial.GetMessageType((*statscommand.Config)(nil)):        typedCreator(statscommand.NewService),
}

func typedCreator[T, D, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P, D) (T, error)) Creator[T, D] {
	return Creator[T, D]{
		NewConfig: func() proto.Message { return P(new(C)) },
		Build: func(ctx context.Context, config proto.Message, deps D) (T, error) {
			return build(ctx, config.(P), deps)
		},
	}
}

func inboundCreator[T proxy.Inbound, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P, *inbound.AlwaysOnInboundHandler) (T, error)) ProxyInboundCreator {
	return typedCreator(func(ctx context.Context, config P, parent *inbound.AlwaysOnInboundHandler) (proxy.Inbound, error) {
		return build(ctx, config, parent)
	})
}

func outboundCreator[T proxy.Outbound, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P, *outbound.Handler) (T, error)) ProxyOutboundCreator {
	return typedCreator(func(ctx context.Context, config P, parent *outbound.Handler) (proxy.Outbound, error) {
		return build(ctx, config, parent)
	})
}

func buildFromConfig[T, D any](ctx context.Context, message *serial.TypedMessage, deps D, creators map[string]Creator[T, D], kind string) (T, proto.Message, error) {
	var zero T
	if message == nil {
		return zero, nil, errors.New("missing ", kind, " configuration")
	}
	creator, ok := creators[message.Type]
	if !ok {
		return zero, nil, errors.New("unsupported ", kind, " configuration: ", message.Type)
	}
	config := creator.NewConfig()
	if err := proto.Unmarshal(message.Value, config); err != nil {
		return zero, nil, errors.New("failed to decode ", kind, " configuration: ", message.Type).Base(err)
	}
	result, err := creator.Build(ctx, config, deps)
	return result, config, err
}

// NewInboundProxy builds an inbound using ProxyInbounds and returns its decoded configuration.
func NewInboundProxy(ctx context.Context, message *serial.TypedMessage, parent *inbound.AlwaysOnInboundHandler) (proxy.Inbound, proto.Message, error) {
	return buildFromConfig(ctx, message, parent, ProxyInbounds, "inbound proxy")
}

// NewOutboundProxy builds an outbound using ProxyOutbounds and returns its decoded configuration.
func NewOutboundProxy(ctx context.Context, message *serial.TypedMessage, h *outbound.Handler) (proxy.Outbound, proto.Message, error) {
	return buildFromConfig(ctx, message, h, ProxyOutbounds, "outbound proxy")
}
