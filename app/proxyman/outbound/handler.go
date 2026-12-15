package outbound

import (
	"context"
	"crypto/rand"
	goerrors "errors"
	"io"
	"math/big"
	"sync"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

func getStatCounter(policyManager *policy.Instance, statsManager *stats.Instance, tag string) (stats.Counter, stats.Counter) {
	var uplinkCounter stats.Counter
	var downlinkCounter stats.Counter

	if len(tag) > 0 && policyManager.ForSystem().Stats.OutboundUplink {
		name := "outbound>>>" + tag + ">>>traffic>>>uplink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			uplinkCounter = c
		}
	}
	if len(tag) > 0 && policyManager.ForSystem().Stats.OutboundDownlink {
		name := "outbound>>>" + tag + ">>>traffic>>>downlink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			downlinkCounter = c
		}
	}

	return uplinkCounter, downlinkCounter
}

type handlerKey struct{}

// FromContext returns the outbound selected for the current dispatch.
func FromContext(ctx context.Context) *Handler {
	h, _ := ctx.Value(handlerKey{}).(*Handler)
	return h
}

// Handler implements outbound.Handler.
type Handler struct {
	Ctx             context.Context
	closeOnce       func() error
	tag             string
	senderSettings  *proxyman.SenderConfig
	StreamSettings  *internet.MemoryStreamConfig
	dialFunc        internet.DialFunc
	proxyConfig     proto.Message
	Proxy           proxy.Outbound
	UplinkCounter   stats.Counter
	DownlinkCounter stats.Counter
}

// CreateProxy builds an outbound proxy and returns the decoded proxy config.
type CreateProxy func(context.Context, *serial.TypedMessage) (proxy.Outbound, proto.Message, error)

// NewHandler creates a new Handler based on the given configuration.
func NewHandler(ctx context.Context, config *configpb.OutboundHandlerConfig, pm *policy.Instance, sm *stats.Instance, create CreateProxy) (outbound.Handler, error) {
	uplinkCounter, downlinkCounter := getStatCounter(pm, sm, config.Tag)
	h := &Handler{
		tag:             config.Tag,
		UplinkCounter:   uplinkCounter,
		DownlinkCounter: downlinkCounter,
	}

	var streamSettings *internet.StreamConfig
	if config.SenderSettings != nil {
		senderSettings, err := config.SenderSettings.GetInstance()
		if err != nil {
			return nil, err
		}
		switch s := senderSettings.(type) {
		case *proxyman.SenderConfig:
			h.senderSettings = s
			streamSettings = s.StreamSettings
		default:
			return nil, errors.New("settings is not SenderConfig")
		}
	}
	mss, err := internet.ToMemoryStreamConfig(streamSettings)
	if err != nil {
		return nil, errors.New("failed to parse stream settings").Base(err)
	}
	dialFunc := internet.Transports[mss.ProtocolName].Dial
	if dialFunc == nil {
		return nil, errors.New(mss.ProtocolName, " dialer not registered")
	}
	h.StreamSettings = mss
	h.dialFunc = dialFunc

	handlerCtx, cancel := context.WithCancel(context.WithValue(ctx, handlerKey{}, h))
	h.Ctx = handlerCtx
	proxyHandler, proxyConfig, err := create(h.Ctx, config.ProxySettings)
	if err != nil {
		cancel()
		return nil, err
	}
	h.Proxy = proxyHandler
	h.proxyConfig = proxyConfig
	h.closeOnce = sync.OnceValue(func() error {
		cancel()
		return common.Close(h.Proxy)
	})
	context.AfterFunc(h.Ctx, func() { _ = h.Close() })
	return h, nil
}

// Tag implements outbound.Handler.
func (h *Handler) Tag() string {
	return h.tag
}

// Dispatch implements outbound.Handler.
func (h *Handler) Dispatch(ctx context.Context, link *buf.Link) {
	// Migrating flows can outlive their original stream, but never their outbound.
	if session.TimeoutOnlyFromContext(ctx) {
		ctx = session.ContextWithTimeoutOnly(context.WithoutCancel(ctx), false)
	}
	ctx, cancel := context.WithCancel(context.WithValue(ctx, handlerKey{}, h))
	defer cancel()

	reader, writer := link.Reader, link.Writer
	abort := func() {
		cancel()
		common.Interrupt(reader)
		common.Interrupt(writer)
	}
	if h.Ctx.Err() != nil || ctx.Err() != nil {
		abort()
		return
	}
	stop := context.AfterFunc(h.Ctx, abort)
	defer stop()

	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if h.senderSettings != nil && h.senderSettings.TargetStrategy.HasStrategy() && ob.Target.Address.Family().IsDomain() {
		if session.SkipDNSResolveFromContext(ctx) {
			errors.LogInfo(ctx, "bypassing targetStrategy ", h.senderSettings.TargetStrategy, " for ", ob.Target, "; preserving target domain")
		} else {
			strategy := h.senderSettings.TargetStrategy
			if ob.Target.Network == net.Network_UDP && ob.OriginalTarget.Address != nil {
				strategy = strategy.GetDynamicStrategy(ob.OriginalTarget.Address.Family())
			}
			ips, err := internet.LookupForIP(ob.Target.Address.Domain(), strategy, nil)
			if err != nil {
				errors.LogInfoInner(ctx, err, "failed to resolve ip for target ", ob.Target.Address.Domain())
				if h.senderSettings.TargetStrategy.ForceIP() {
					err := errors.New("failed to resolve ip for target ", ob.Target.Address.Domain()).Base(err)
					session.SubmitOutboundErrorToOriginator(ctx, err)
					if stop() {
						abort()
					}
					return
				}
			} else {
				unchangedDomain := ob.Target.Address.Domain()
				ob.Target.Address = net.IPAddress(ips[dice.Roll(len(ips))])
				errors.LogInfo(ctx, "target: ", unchangedDomain, " resolved to: ", ob.Target.Address.String())
			}
		}
	}
	if ob.Target.Network == net.Network_UDP && ob.OriginalTarget.Address != nil && ob.OriginalTarget.Address != ob.Target.Address {
		link.Reader = &buf.EndpointOverrideReader{Reader: link.Reader, Dest: ob.Target.Address, OriginalDest: ob.OriginalTarget.Address}
		link.Writer = &buf.EndpointOverrideWriter{Writer: link.Writer, Dest: ob.Target.Address, OriginalDest: ob.OriginalTarget.Address}
	}

	err := h.Proxy.Process(ctx, link, h)
	if !stop() {
		return
	}
	var completion interface{ DeferWriterClose() bool }
	if goerrors.As(err, &completion) && completion.DeferWriterClose() {
		go common.Close(writer)
		common.Interrupt(reader)
		return
	}
	var errC error
	if err != nil {
		errC = errors.Cause(err)
		if goerrors.Is(errC, io.EOF) || goerrors.Is(errC, io.ErrClosedPipe) || goerrors.Is(errC, context.Canceled) {
			err = nil
		}
	}
	if err != nil {
		// Ensure outbound ray is properly closed.
		err := errors.New("failed to process outbound traffic").Base(err)
		session.SubmitOutboundErrorToOriginator(ctx, err)
		errors.LogInfo(ctx, err.Error())
		common.Interrupt(writer)
	} else {
		if errC != nil && goerrors.Is(errC, io.ErrClosedPipe) {
			common.Interrupt(writer)
		} else {
			common.Close(writer)
		}
	}
	common.Interrupt(reader)
}

func (h *Handler) DestIpAddress() net.IP {
	return internet.DestIpAddress()
}

func (h *Handler) prepareGateway(ctx context.Context) {
	if h.senderSettings != nil && h.senderSettings.Via != nil {
		outbounds := session.OutboundsFromContext(ctx)
		ob := outbounds[len(outbounds)-1]
		h.SetOutboundGateway(ctx, ob)
	}
}

// DialTCP implements internet.Dialer.
func (h *Handler) DialTCP(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	h.prepareGateway(ctx)
	conn, err := h.dialFunc(ctx, dest, h.StreamSettings)
	return h.getStatCouterConnection(conn), err
}

// DialUDP implements internet.Dialer.
func (h *Handler) DialUDP(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	h.prepareGateway(ctx)
	dest.Network = net.Network_UDP
	conn, err := h.StreamSettings.FinalMask.DialUDP(ctx, dest)
	return h.getStatCouterConnection(conn), err
}

func (h *Handler) SetOutboundGateway(ctx context.Context, ob *session.Outbound) {
	if ob.Gateway == nil && h.senderSettings != nil && h.senderSettings.Via != nil &&
		(h.StreamSettings.SocketSettings == nil || len(h.StreamSettings.SocketSettings.DialerProxy) == 0) {
		var domain string
		addr := h.senderSettings.Via.AsAddress()
		domain = h.senderSettings.Via.GetDomain()
		switch {
		case h.senderSettings.ViaCidr != "":
			ob.Gateway = ParseRandomIP(addr, h.senderSettings.ViaCidr)
		case domain == "origin":
			if inbound := session.InboundFromContext(ctx); inbound != nil {
				if inbound.Local.IsValid() && inbound.Local.Address.Family().IsIP() {
					ob.Gateway = inbound.Local.Address
					errors.LogDebug(ctx, "use inbound local ip as sendthrough: ", inbound.Local.Address.String())
				}
			}
		case domain == "srcip":
			if inbound := session.InboundFromContext(ctx); inbound != nil {
				if inbound.Source.IsValid() && inbound.Source.Address.Family().IsIP() {
					ob.Gateway = inbound.Source.Address
					errors.LogDebug(ctx, "use inbound source ip as sendthrough: ", inbound.Source.Address.String())
				}
			}
		default: // case addr.Family().IsDomain():
			ob.Gateway = addr
		}
	}
}

func (h *Handler) getStatCouterConnection(conn stat.Connection) stat.Connection {
	if h.UplinkCounter != nil || h.DownlinkCounter != nil {
		return &stat.CounterConnection{
			Connection:   conn,
			ReadCounter:  h.DownlinkCounter,
			WriteCounter: h.UplinkCounter,
		}
	}
	return conn
}

// Start implements common.Runnable.
func (h *Handler) Start() error {
	return nil
}

// Close implements common.Closable.
func (h *Handler) Close() error {
	return h.closeOnce()
}

// SenderSettings implements outbound.Handler.
func (h *Handler) SenderSettings() *serial.TypedMessage {
	return serial.ToTypedMessage(h.senderSettings)
}

// ProxySettings implements outbound.Handler.
func (h *Handler) ProxySettings() *serial.TypedMessage {
	return serial.ToTypedMessage(h.proxyConfig)
}

func ParseRandomIP(addr net.Address, prefix string) net.Address {
	_, ipnet, _ := net.ParseCIDR(addr.IP().String() + "/" + prefix)

	ones, bits := ipnet.Mask.Size()
	subnetSize := new(big.Int).Lsh(big.NewInt(1), uint(bits-ones))

	rnd, _ := rand.Int(rand.Reader, subnetSize)

	startInt := new(big.Int).SetBytes(ipnet.IP)
	rndInt := new(big.Int).Add(startInt, rnd)

	rndBytes := rndInt.Bytes()
	padded := make([]byte, len(ipnet.IP))
	copy(padded[len(padded)-len(rndBytes):], rndBytes)

	return net.ParseAddress(net.IP(padded).String())
}
