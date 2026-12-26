package inbound

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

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
	"github.com/xtls/xray-core/transport/internet/ebpf"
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

type handlerKey struct{}

func ContextWithHandler(ctx context.Context, h *AlwaysOnInboundHandler) context.Context {
	return context.WithValue(ctx, handlerKey{}, h)
}

// FromContext returns the inbound that owns the current session.
func FromContext(ctx context.Context) *AlwaysOnInboundHandler {
	h, _ := ctx.Value(handlerKey{}).(*AlwaysOnInboundHandler)
	return h
}

type AlwaysOnInboundHandler struct {
	Ctx             context.Context
	Tag             string
	Source          net.Destination
	StreamSettings  *internet.MemoryStreamConfig
	SniffingRequest session.SniffingRequest
	Proxy           proxy.Inbound
	UplinkCounter   stats.Counter
	DownlinkCounter stats.Counter

	proxyConfig    proto.Message
	receiverConfig *proxyman.ReceiverConfig
	dispatcher     routing.Dispatcher
	mu             sync.Mutex
	workers        []worker
	cancel         context.CancelFunc
	closeOnce      func() error
}

// CreateProxy builds an inbound proxy and returns the decoded proxy config.
type CreateProxy func(context.Context, *serial.TypedMessage) (proxy.Inbound, proto.Message, error)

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

	if receiverConfig.ReceiveOriginalDestination {
		if mss.SocketSettings == nil {
			mss.SocketSettings = &internet.SocketConfig{}
		}
		if mss.SocketSettings.Tproxy == internet.SocketConfig_Off {
			mss.SocketSettings.Tproxy = internet.SocketConfig_Redirect
		}
		mss.SocketSettings.ReceiveOriginalDestAddress = true
	}

	uplinkCounter, downlinkCounter := getStatCounter(pm, sm, tag)
	h := &AlwaysOnInboundHandler{
		receiverConfig:  receiverConfig,
		StreamSettings:  mss,
		Source:          src,
		SniffingRequest: sniffingRequest,
		Tag:             tag,
		UplinkCounter:   uplinkCounter,
		DownlinkCounter: downlinkCounter,
		dispatcher:      dispatcher,
	}
	h.Ctx, h.cancel = context.WithCancel(ContextWithHandler(ctx, h))
	p, proxyConfig, err := create(h.Ctx, settings)
	if err != nil {
		h.cancel()
		return nil, err
	}
	initialized := false
	defer func() {
		if !initialized {
			h.cancel()
			_ = common.Close(p)
		}
	}()
	h.Proxy = p
	h.proxyConfig = proxyConfig

	nl := p.Network()
	pl := receiverConfig.PortList
	address := receiverConfig.Listen.AsAddress()
	if address == nil {
		address = net.AnyIP
	}

	var listenFunc internet.ListenFunc
	if pl == nil && net.HasNetwork(nl, net.Network_UNIX) {
		if !address.Family().IsDomain() || address.Domain() == "localhost" {
			return nil, errors.New("unix socket requires a socket path listen address")
		}
		listenFunc = internet.Transports[mss.ProtocolName].Listen
		if listenFunc == nil {
			return nil, errors.New(mss.ProtocolName, " listener not registered.")
		}
		h.workers = append(h.workers, &inboundWorker{
			gateway:    net.Destination{Network: net.Network_UNIX, Address: address, Port: 0},
			handler:    h,
			listenFunc: listenFunc,
		})
	}
	if pl != nil {
		if address.Family().IsDomain() {
			if address.Domain() != "localhost" {
				return nil, errors.New("domain address is not allowed for listening: ", address.Domain())
			}
			address = net.LocalHostIP
		}
		hasTCP := net.HasNetwork(nl, net.Network_TCP)
		hasUDP := net.HasNetwork(nl, net.Network_UDP)
		if hasTCP {
			listenFunc = internet.Transports[mss.ProtocolName].Listen
			if listenFunc == nil {
				return nil, errors.New(mss.ProtocolName, " listener not registered.")
			}
		}
		for _, pr := range pl.Range {
			for port := pr.From; port <= pr.To; port++ {
				if hasTCP {
					if port == 0 {
						return nil, errors.New("port 0 is not allowed for listening on TCP")
					}
					h.workers = append(h.workers, &inboundWorker{
						gateway:    net.Destination{Network: net.Network_TCP, Address: address, Port: net.Port(port)},
						handler:    h,
						listenFunc: listenFunc,
					})
				}
				if hasUDP {
					h.workers = append(h.workers, &inboundWorker{
						gateway: net.Destination{Network: net.Network_UDP, Address: address, Port: net.Port(port)},
						handler: h,
					})
				}
			}
		}
	}

	if mss.SocketSettings.GetTproxy() == internet.SocketConfig_EBPF {
		ew := "tproxy ebpf in inbound [" + tag + "]"

		errors.LogDebug(ctx, "creating "+ew)

		if uint32(mss.SocketSettings.Mark) == ebpf.Mark {
			return nil, errors.New(
				ew+" reserves socket mark ", ebpf.Mark, " for local delivery",
			)
		}

		if pl == nil || len(pl.Range) != 1 ||
			pl.Range[0].From != pl.Range[0].To {
			return nil, errors.New(
				ew + " requires a single port, not a range",
			)
		}

		port, err := net.PortFromInt(pl.Range[0].From)
		if err != nil {
			return nil, errors.New(
				ew + " requires a valid port",
			).Base(err)
		}

		if !address.Family().IsIP() {
			return nil, errors.New(
				ew + " requires an IP listen address",
			)
		}
		// IsIP guarantees a 4- or 16-byte address.
		ip, _ := netip.AddrFromSlice(address.IP())

		if !receiverConfig.ReceiveOriginalDestination {
			return nil, errors.New(
				ew + " requires followRedirect: true",
			)
		}

		es := mss.SocketSettings.GetEbpfSettings()

		wo := ebpf.WatchOptions{
			Patterns: es.GetInterfaces(),
			ListenOn: netip.AddrPortFrom(ip.Unmap(), port.Value()),
			Networks: nl,
			SyncInterval: time.Duration(
				es.GetInterfacesSyncInterval(),
			) * time.Second,
		}

		if err := wo.Check(); err != nil {
			return nil, errors.New(ew).Base(err)
		}

		worker := ebpfWorker{
			ctx:  h.Ctx,
			opts: wo,
		}

		// Start the watcher last so it stops before the listeners.
		h.workers = append(h.workers, &worker)
	}

	h.closeOnce = sync.OnceValue(h.closeResources)
	initialized = true
	context.AfterFunc(h.Ctx, func() { _ = h.Close() })
	return h, nil
}

// Start implements common.Runnable.
func (h *AlwaysOnInboundHandler) Start() error {
	h.mu.Lock()
	err := h.start()
	h.mu.Unlock()
	if err != nil {
		// Release h.mu before Close so closeResources can acquire it without deadlocking.
		return errors.Combine(err, h.Close())
	}
	return nil
}

func (h *AlwaysOnInboundHandler) start() error {
	if err := h.Ctx.Err(); err != nil {
		return err
	}
	// Some inbounds, such as TUN, start their own listeners.
	if run, ok := h.Proxy.(common.Runnable); ok {
		if err := run.Start(); err != nil {
			return errors.New("failed to start proxy").Base(err)
		}
	}
	for _, worker := range h.workers {
		if err := h.Ctx.Err(); err != nil {
			return err
		}
		if err := worker.Start(); err != nil {
			return errors.New("failed to start inbound worker").Base(err)
		}
	}
	return h.Ctx.Err()
}

// Close implements common.Closable.
func (h *AlwaysOnInboundHandler) Close() error {
	return h.closeOnce()
}

func (h *AlwaysOnInboundHandler) closeResources() error {
	// Cancel first so an in-flight Start observes h.Ctx.Err() and unwinds before we wait on h.mu.
	h.cancel()

	h.mu.Lock()
	defer h.mu.Unlock()

	var errs []error
	// Attempt eBPF detachment before closing its listeners.
	for _, worker := range slices.Backward(h.workers) {
		errs = append(errs, worker.Close())
	}
	errs = append(errs, common.Close(h.Proxy))
	if err := errors.Combine(errs...); err != nil {
		return errors.New("failed to close all resources").Base(err)
	}
	return nil
}

// ReceiverSettings returns the serialized receiver configuration.
func (h *AlwaysOnInboundHandler) ReceiverSettings() *serial.TypedMessage {
	return serial.ToTypedMessage(h.receiverConfig)
}

// ProxySettings returns the serialized proxy configuration.
func (h *AlwaysOnInboundHandler) ProxySettings() *serial.TypedMessage {
	return serial.ToTypedMessage(h.proxyConfig)
}
