package core

import (
	"context"
	"reflect"

	"github.com/xtls/xray-core/common/errors"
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
)

// Creator builds a component from a typed config value and dependencies.
type Creator[T, D any] struct {
	Build func(context.Context, interface{}, D) (T, error)
}

type (
	ProxyInboundCreator  = Creator[proxy.Inbound, proxy.Dependencies]
	ProxyOutboundCreator = Creator[proxy.Outbound, proxy.Dependencies]
)

// ProxyInbounds maps config types to inbound creators. Update it before creating instances or handlers.
var ProxyInbounds = map[reflect.Type]ProxyInboundCreator{
	reflect.TypeOf((*dokodemo.Config)(nil)):                        inboundCreator(dokodemo.New),
	reflect.TypeOf((*http.ServerConfig)(nil)):                      inboundCreator(http.NewServer),
	reflect.TypeOf((*hysteria.ServerConfig)(nil)):                  inboundCreator(hysteria.NewServer),
	reflect.TypeOf((*masque.ServerConfig)(nil)):                    inboundCreator(masque.NewServer),
	reflect.TypeOf((*shadowsocks.ServerConfig)(nil)):               inboundCreator(shadowsocks.NewServer),
	reflect.TypeOf((*shadowsocks_2022.ServerConfig)(nil)):          inboundCreator(shadowsocks_2022.NewServer),
	reflect.TypeOf((*shadowsocks_2022.MultiUserServerConfig)(nil)): inboundCreator(shadowsocks_2022.NewMultiServer),
	reflect.TypeOf((*shadowsocks_2022.RelayServerConfig)(nil)):     inboundCreator(shadowsocks_2022.NewRelayServer),
	reflect.TypeOf((*socks.ServerConfig)(nil)):                     inboundCreator(socks.NewServer),
	reflect.TypeOf((*trojan.ServerConfig)(nil)):                    inboundCreator(trojan.NewServer),
	reflect.TypeOf((*tun.Config)(nil)):                             inboundCreator(tun.New),
	reflect.TypeOf((*vlessinbound.Config)(nil)):                    inboundCreator(vlessinbound.NewFromConfig),
	reflect.TypeOf((*vmessinbound.Config)(nil)):                    inboundCreator(vmessinbound.New),
	reflect.TypeOf((*wireguard.DeviceConfig)(nil)): inboundCreator(func(ctx context.Context, cfg *wireguard.DeviceConfig) (*wireguard.Server, error) {
		if cfg.IsClient {
			return nil, errors.New("WireGuard inbound requires a server configuration")
		}
		return wireguard.NewServer(ctx, cfg)
	}),
}

// ProxyOutbounds maps config types to outbound creators. Update it before creating instances or handlers.
var ProxyOutbounds = map[reflect.Type]ProxyOutboundCreator{
	reflect.TypeOf((*dns.Config)(nil)):                    outboundCreator(dns.New),
	reflect.TypeOf((*freedom.Config)(nil)):                outboundCreator(freedom.New),
	reflect.TypeOf((*http.ClientConfig)(nil)):             outboundCreator(http.NewClient),
	reflect.TypeOf((*hysteria.ClientConfig)(nil)):         outboundCreator(hysteria.NewClient),
	reflect.TypeOf((*loopback.Config)(nil)):               outboundCreator(loopback.New),
	reflect.TypeOf((*masque.ClientConfig)(nil)):           outboundCreator(masque.NewClient),
	reflect.TypeOf((*shadowsocks.ClientConfig)(nil)):      outboundCreator(shadowsocks.NewClient),
	reflect.TypeOf((*shadowsocks_2022.ClientConfig)(nil)): outboundCreator(shadowsocks_2022.NewClient),
	reflect.TypeOf((*socks.ClientConfig)(nil)):            outboundCreator(socks.NewClient),
	reflect.TypeOf((*trojan.ClientConfig)(nil)):           outboundCreator(trojan.NewClient),
	reflect.TypeOf((*vlessoutbound.Config)(nil)):          outboundCreator(vlessoutbound.New),
	reflect.TypeOf((*vmessoutbound.Config)(nil)):          outboundCreator(vmessoutbound.New),
	reflect.TypeOf((*wireguard.DeviceConfig)(nil)): outboundCreator(func(ctx context.Context, cfg *wireguard.DeviceConfig) (*wireguard.Handler, error) {
		if !cfg.IsClient {
			return nil, errors.New("WireGuard outbound requires a client configuration")
		}
		return wireguard.NewClient(ctx, cfg)
	}),
}

func typedCreator[T, D, C any](build func(context.Context, *C, D) (T, error)) Creator[T, D] {
	return Creator[T, D]{
		Build: func(ctx context.Context, config interface{}, deps D) (T, error) {
			return build(ctx, config.(*C), deps)
		},
	}
}

func inboundCreator[T proxy.Inbound, C any](build func(context.Context, *C) (T, error)) ProxyInboundCreator {
	return typedCreator(func(ctx context.Context, config *C, deps proxy.Dependencies) (proxy.Inbound, error) {
		return build(proxy.ContextWithDependencies(ctx, deps), config)
	})
}

func outboundCreator[T proxy.Outbound, C any](build func(context.Context, *C) (T, error)) ProxyOutboundCreator {
	return typedCreator(func(ctx context.Context, config *C, deps proxy.Dependencies) (proxy.Outbound, error) {
		return build(proxy.ContextWithDependencies(ctx, deps), config)
	})
}

func buildFromConfig[T, D any](ctx context.Context, config interface{}, deps D, creators map[reflect.Type]Creator[T, D], kind string) (T, interface{}, error) {
	var zero T
	if config == nil {
		return zero, nil, errors.New("missing ", kind, " configuration")
	}
	typ := reflect.TypeOf(config)
	creator, ok := creators[typ]
	if !ok {
		return zero, nil, errors.New("unsupported ", kind, " configuration: ", typ)
	}
	result, err := creator.Build(ctx, config, deps)
	return result, config, err
}

// NewInboundProxy builds an inbound using ProxyInbounds and returns its configuration.
func NewInboundProxy(ctx context.Context, config interface{}, deps proxy.Dependencies) (proxy.Inbound, interface{}, error) {
	return buildFromConfig(ctx, config, deps, ProxyInbounds, "inbound proxy")
}

// NewOutboundProxy builds an outbound using ProxyOutbounds and returns its configuration.
func NewOutboundProxy(ctx context.Context, config interface{}, deps proxy.Dependencies) (proxy.Outbound, interface{}, error) {
	return buildFromConfig(ctx, config, deps, ProxyOutbounds, "outbound proxy")
}
