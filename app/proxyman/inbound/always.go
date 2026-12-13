package inbound

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

func getStatCounter(policyManager *policy.Instance, statsManager *stats.Instance, tag string) (stats.Counter, stats.Counter) {
	var uplinkCounter stats.Counter
	var downlinkCounter stats.Counter

	if len(tag) > 0 && policyManager.ForSystem().Stats.InboundUplink {
		name := "inbound>>>" + tag + ">>>traffic>>>uplink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			uplinkCounter = c
		}
	}
	if len(tag) > 0 && policyManager.ForSystem().Stats.InboundDownlink {
		name := "inbound>>>" + tag + ">>>traffic>>>downlink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			downlinkCounter = c
		}
	}

	return uplinkCounter, downlinkCounter
}

type AlwaysOnInboundHandler struct {
	proxyConfig    proto.Message
	receiverConfig *proxyman.ReceiverConfig
	streamSettings *internet.MemoryStreamConfig
	source         net.Destination
	sniffing       session.SniffingRequest
	proxy          proxy.Inbound
	workers        []*inboundWorker
	tag            string
	cancel         context.CancelFunc
	closeOnce      func() error
}

// CreateProxy builds an inbound proxy and returns the decoded proxy config.
type CreateProxy func(context.Context, *serial.TypedMessage, *AlwaysOnInboundHandler) (proxy.Inbound, proto.Message, error)

func NewAlwaysOnInboundHandler(ctx context.Context, tag string, receiverConfig *proxyman.ReceiverConfig, settings *serial.TypedMessage, pm *policy.Instance, sm *stats.Instance, dispatcher routing.Dispatcher, create CreateProxy) (*AlwaysOnInboundHandler, error) {
	sniffingRequest, err := proxyman.BuildSniffingRequest(receiverConfig.SniffingSettings)
	if err != nil {
		return nil, err
	}
	src := net.TCPDestination(net.AnyIP, 0)
	if receiverConfig.Listen != nil {
		src.Address = receiverConfig.Listen.AsAddress()
	}
	if receiverConfig.PortList != nil && len(receiverConfig.PortList.Range) > 0 {
		src.Port = net.Port(receiverConfig.PortList.Range[0].From)
	}
	mss, err := internet.ToMemoryStreamConfig(receiverConfig.StreamSettings)
	if err != nil {
		return nil, errors.New("failed to parse stream config").Base(err)
	}

	handlerCtx, cancel := context.WithCancel(ctx)
	h := &AlwaysOnInboundHandler{
		receiverConfig: receiverConfig,
		streamSettings: mss,
		source:         src,
		sniffing:       sniffingRequest,
		tag:            tag,
		cancel:         cancel,
	}
	p, proxyConfig, err := create(handlerCtx, settings, h)
	if err != nil {
		cancel()
		return nil, err
	}
	h.proxy = p
	h.proxyConfig = proxyConfig

	uplinkCounter, downlinkCounter := getStatCounter(pm, sm, tag)

	nl := p.Network()
	pl := receiverConfig.PortList
	address := receiverConfig.Listen.AsAddress()
	if address == nil {
		address = net.AnyIP
	}

	if receiverConfig.ReceiveOriginalDestination {
		if mss.SocketSettings == nil {
			mss.SocketSettings = &internet.SocketConfig{}
		}
		if mss.SocketSettings.Tproxy == internet.SocketConfig_Off {
			mss.SocketSettings.Tproxy = internet.SocketConfig_Redirect
		}
		mss.SocketSettings.ReceiveOriginalDestAddress = true
	}
	addWorker := func(network net.Network, port net.Port) {
		h.workers = append(h.workers, &inboundWorker{
			gateway:         net.Destination{Network: network, Address: address, Port: port},
			proxy:           p,
			stream:          mss,
			tag:             tag,
			dispatcher:      dispatcher,
			sniffingRequest: sniffingRequest,
			uplinkCounter:   uplinkCounter,
			downlinkCounter: downlinkCounter,
			ctx:             handlerCtx,
		})
	}
	if pl == nil && net.HasNetwork(nl, net.Network_UNIX) {
		addWorker(net.Network_UNIX, 0)
	}
	if pl != nil {
		for _, pr := range pl.Range {
			for port := pr.From; port <= pr.To; port++ {
				for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
					if net.HasNetwork(nl, network) {
						addWorker(network, net.Port(port))
					}
				}
			}
		}
	}

	h.closeOnce = sync.OnceValue(h.closeResources)
	return h, nil
}

// StreamSettings returns the transport settings shared with the listeners.
func (h *AlwaysOnInboundHandler) StreamSettings() *internet.MemoryStreamConfig {
	return h.streamSettings
}

// Source returns the configured listen address and first port.
func (h *AlwaysOnInboundHandler) Source() net.Destination { return h.source }

// SniffingRequest returns the handler's sniffing configuration.
func (h *AlwaysOnInboundHandler) SniffingRequest() session.SniffingRequest { return h.sniffing }

// Start implements common.Runnable.
func (h *AlwaysOnInboundHandler) Start() error {
	// Some inbounds, such as TUN, start their own listeners.
	if run, ok := h.proxy.(common.Runnable); ok {
		if err := run.Start(); err != nil {
			return errors.Combine(errors.New("failed to start proxy").Base(err), h.Close())
		}
	}
	for _, worker := range h.workers {
		if err := worker.Start(); err != nil {
			return errors.Combine(err, h.Close())
		}
	}
	return nil
}

// Close implements common.Closable.
func (h *AlwaysOnInboundHandler) Close() error {
	return h.closeOnce()
}

func (h *AlwaysOnInboundHandler) closeResources() error {
	h.cancel()

	var errs []error
	for _, worker := range h.workers {
		errs = append(errs, worker.Close())
	}
	errs = append(errs, common.Close(h.proxy))
	if err := errors.Combine(errs...); err != nil {
		return errors.New("failed to close all resources").Base(err)
	}
	return nil
}

func (h *AlwaysOnInboundHandler) Tag() string {
	return h.tag
}

func (h *AlwaysOnInboundHandler) GetInbound() proxy.Inbound {
	return h.proxy
}

// ReceiverSettings implements inbound.Handler.
func (h *AlwaysOnInboundHandler) ReceiverSettings() *serial.TypedMessage {
	return serial.ToTypedMessage(h.receiverConfig)
}

// ProxySettings implements inbound.Handler.
func (h *AlwaysOnInboundHandler) ProxySettings() *serial.TypedMessage {
	return serial.ToTypedMessage(h.proxyConfig)
}
