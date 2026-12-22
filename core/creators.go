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

// Creator pairs a configuration type with its constructor.
type Creator[F any] struct {
	Build F
}

type (
	ProxyInboundCreator  = Creator[func(context.Context, interface{}) (proxy.Inbound, error)]
	ProxyOutboundCreator = Creator[func(context.Context, interface{}) (proxy.Outbound, error)]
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
	reflect.TypeOf((*vlessinbound.Config)(nil)):                    inboundCreator(vlessinbound.New),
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

func inboundCreator[T proxy.Inbound, C any](build func(context.Context, *C) (T, error)) ProxyInboundCreator {
	return ProxyInboundCreator{
		Build: func(ctx context.Context, config interface{}) (proxy.Inbound, error) {
			return build(ctx, config.(*C))
		},
	}
}

func outboundCreator[T proxy.Outbound, C any](build func(context.Context, *C) (T, error)) ProxyOutboundCreator {
	return ProxyOutboundCreator{
		Build: func(ctx context.Context, config interface{}) (proxy.Outbound, error) {
			return build(ctx, config.(*C))
		},
	}
}

func decodeConfig[F any](config interface{}, creators map[reflect.Type]Creator[F], kind string) (F, interface{}, error) {
	var zero F
	if config == nil {
		return zero, nil, errors.New("missing ", kind, " configuration")
	}
	typ := reflect.TypeOf(config)
	creator, ok := creators[typ]
	if !ok {
		return zero, nil, errors.New("unsupported ", kind, " configuration: ", typ)
	}
	return creator.Build, config, nil
}

// NewInboundProxy builds the proxy and returns its configuration.
func NewInboundProxy(ctx context.Context, config interface{}) (proxy.Inbound, interface{}, error) {
	build, cfg, err := decodeConfig(config, ProxyInbounds, "inbound proxy")
	if err != nil {
		return nil, nil, err
	}
	p, err := build(ctx, cfg)
	return p, cfg, err
}

// NewOutboundProxy builds the proxy and returns its configuration.
func NewOutboundProxy(ctx context.Context, config interface{}) (proxy.Outbound, interface{}, error) {
	build, cfg, err := decodeConfig(config, ProxyOutbounds, "outbound proxy")
	if err != nil {
		return nil, nil, err
	}
	p, err := build(ctx, cfg)
	return p, cfg, err
}
