package dispatcher

import (
	"cmp"
	"context"
	goerrors "errors"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

var errSniffingTimeout = errors.New("timeout on sniffing")

// Native readers own attempted-input accounting, timeout and interruption.
type nativeReader interface {
	buf.TimeoutReader
	common.Interruptible
	SetUplinkCounter(stats.Counter)
}

type cachedReader struct {
	sync.Mutex
	reader buf.TimeoutReader
	cache  buf.MultiBuffer
}

func (r *cachedReader) Cache(b *buf.Buffer, deadline time.Duration) error {
	mb, err := r.reader.ReadMultiBufferTimeout(deadline)
	if err != nil {
		return err
	}
	r.Lock()
	if !mb.IsEmpty() {
		r.cache, _ = buf.MergeMulti(r.cache, mb)
	}
	b.Clear()
	rawBytes := b.Extend(min(r.cache.Len(), b.Cap()))
	n := r.cache.Copy(rawBytes)
	b.Resize(0, int32(n))
	r.Unlock()
	return nil
}

func (r *cachedReader) readInternal() buf.MultiBuffer {
	r.Lock()
	defer r.Unlock()

	if r.cache != nil && !r.cache.IsEmpty() {
		mb := r.cache
		r.cache = nil
		return mb
	}

	return nil
}

func (r *cachedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBuffer()
}

func (r *cachedReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBufferTimeout(timeout)
}

func (r *cachedReader) Interrupt() {
	r.Lock()
	if r.cache != nil {
		r.cache = buf.ReleaseMulti(r.cache)
	}
	r.Unlock()
	common.Interrupt(r.reader)
}

// DefaultDispatcher is a default implementation of Dispatcher.
type DefaultDispatcher struct {
	ohm    outbound.Manager
	router routing.Router
	policy policy.Manager
	stats  stats.Manager
	fdns   dns.FakeDNSEngine
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		d := new(DefaultDispatcher)
		if err := core.RequireFeatures(ctx, func(om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager, dc dns.Client) error {
			core.OptionalFeatures(ctx, func(fdns dns.FakeDNSEngine) {
				d.fdns = fdns
			})
			return d.Init(config.(*Config), om, router, pm, sm)
		}); err != nil {
			return nil, err
		}
		return d, nil
	}))
}

// Init initializes DefaultDispatcher.
func (d *DefaultDispatcher) Init(config *Config, om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager) error {
	d.ohm = om
	d.router = router
	d.policy = pm
	d.stats = sm
	return nil
}

// Type implements common.HasType.
func (*DefaultDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

// Start implements common.Runnable.
func (*DefaultDispatcher) Start() error {
	return nil
}

// Close implements common.Closable.
func (*DefaultDispatcher) Close() error { return nil }

func userStats(ctx context.Context, policyManager policy.Manager) (*session.Inbound, policy.Stats) {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil || inbound.User.Email == "" {
		return nil, policy.Stats{}
	}
	return inbound, policyManager.ForLevel(inbound.User.Level).Stats
}

func userCounters(ctx context.Context, policyManager policy.Manager, statsManager stats.Manager) (uplink, downlink stats.Counter) {
	inbound, p := userStats(ctx, policyManager)
	if inbound == nil {
		return
	}
	user := inbound.User
	if p.UserUplink {
		uplink, _ = statsManager.GetOrRegisterCounter("user>>>" + user.Email + ">>>traffic>>>uplink")
	}
	if p.UserDownlink {
		downlink, _ = statsManager.GetOrRegisterCounter("user>>>" + user.Email + ">>>traffic>>>downlink")
	}
	if p.UserOnline {
		if online, _ := statsManager.GetOrRegisterOnlineMap("user>>>" + user.Email + ">>>online"); online != nil {
			ip := inbound.Source.Address.String()
			online.AddIP(ip)
			context.AfterFunc(cmp.Or(inbound.OnlineContext, ctx), func() { online.RemoveIP(ip) })
		}
	}
	return
}

func WrapLink(ctx context.Context, policyManager policy.Manager, statsManager stats.Manager, link *transport.Link) *transport.Link {
	uplinkCounter, downlink := userCounters(ctx, policyManager, statsManager)
	if downlink != nil {
		link.Writer = &SizeStatWriter{Counter: downlink, Writer: link.Writer}
	}

	if reader, ok := link.Reader.(nativeReader); ok {
		reader.SetUplinkCounter(uplinkCounter)
	} else {
		link.Reader = &buf.TimeoutWrapperReader{Reader: link.Reader, Counter: uplinkCounter}
	}
	return link
}

func (d *DefaultDispatcher) shouldOverride(ctx context.Context, result SniffResult, request session.SniffingRequest, destination net.Destination) bool {
	domain := result.Domain()
	if domain == "" {
		return false
	}
	if request.ExcludeForDomain != nil && request.ExcludeForDomain.MatchAny(strings.ToLower(domain)) {
		return false
	}
	if request.ExcludeForIP != nil && destination.Address.Family().IsIP() && request.ExcludeForIP.Match(destination.Address.IP()) {
		return false
	}
	protocolString := result.Protocol()
	if resComp, ok := result.(SnifferResultComposite); ok {
		protocolString = resComp.ProtocolForDomainResult()
	}
	for _, p := range request.OverrideDestinationForProtocol {
		if strings.HasPrefix(protocolString, p) || strings.HasPrefix(p, protocolString) {
			return true
		}
		if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && protocolString != "bittorrent" && p == "fakedns" &&
			fkr0.IsIPInIPPool(destination.Address) {
			errors.LogInfo(ctx, "Using sniffer ", protocolString, " since the fake DNS missed")
			return true
		}
		if resultSubset, ok := result.(SnifferIsProtoSubsetOf); ok {
			if resultSubset.IsProtoSubsetOf(p) {
				return true
			}
		}
	}

	return false
}

// The application dial stays in one accounting scope across route reentry.
type nativeDialKey struct{}

// Dial opens the actual endpoint when the selected handler provides one.
func (d *DefaultDispatcher) Dial(ctx context.Context, destination net.Destination) (net.Conn, error) {
	if !destination.IsValid() {
		return nil, errors.New("Dispatcher: Invalid destination.")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	nested := ctx.Value(nativeDialKey{}) != nil
	if !nested {
		ctx = context.WithValue(ctx, nativeDialKey{}, true)
	}
	ctx = dispatchContext(ctx, destination)
	request := session.ContentFromContext(ctx).SniffingRequest
	if request.Enabled {
		if !request.MetadataOnly {
			return d.dialAfterSniffing(ctx, destination, nested), nil
		}
		destination = d.sniffDestination(ctx, destination, nil)
	}
	return d.dialRoute(ctx, destination, nested)
}

func (d *DefaultDispatcher) dialRoute(ctx context.Context, destination net.Destination, nested bool) (net.Conn, error) {
	ctx, handler, err := d.selectOutbound(ctx, destination)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if native, ok := handler.(interface {
		DialNative(context.Context, net.Destination) (net.Conn, error)
	}); ok {
		conn, err := native.DialNative(ctx, destination)
		if !goerrors.Is(err, routing.ErrNativeDialUnsupported) {
			if cancelErr := ctx.Err(); cancelErr != nil {
				common.Close(conn)
				err = cancelErr
			}
			if err != nil {
				if !nested {
					session.SubmitOutboundErrorToOriginator(ctx, err)
				}
				return nil, err
			}
			if !nested {
				uplink, downlink := userCounters(ctx, d.policy, d.stats)
				if uplink != nil || downlink != nil {
					conn = &stat.CounterConnection{Connection: conn, WriteCounter: uplink, ReadCounter: downlink}
				}
			}
			return conn, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("outbound ", handler.Tag(), " requires DispatchLink").Base(routing.ErrNativeDialUnsupported)
}

// DispatchLink implements routing.Dispatcher.
func (d *DefaultDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *transport.Link) error {
	if !destination.IsValid() {
		return errors.New("Dispatcher: Invalid destination.")
	}
	ctx = dispatchContext(ctx, destination)
	d.dispatchLink(ctx, destination, WrapLink(ctx, d.policy, d.stats, outbound))
	return nil
}

func dispatchContext(ctx context.Context, destination net.Destination) context.Context {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	if session.ContentFromContext(ctx) == nil {
		ctx = session.ContextWithContent(ctx, new(session.Content))
	}
	return ctx
}

func (d *DefaultDispatcher) dispatchLink(ctx context.Context, destination net.Destination, outbound *transport.Link) {
	request := session.ContentFromContext(ctx).SniffingRequest
	if request.Enabled {
		cReader := &cachedReader{reader: outbound.Reader.(buf.TimeoutReader)}
		outbound.Reader = cReader
		destination = d.sniffDestination(ctx, destination, cReader)
	}
	d.routedDispatch(ctx, outbound, destination)
}

func (d *DefaultDispatcher) sniffDestination(ctx context.Context, destination net.Destination, reader *cachedReader) net.Destination {
	content := session.ContentFromContext(ctx)
	request := content.SniffingRequest
	result, err := sniffer(ctx, reader, request.MetadataOnly, destination.Network)
	if err != nil {
		return destination
	}
	content.Protocol = result.Protocol()
	if !d.shouldOverride(ctx, result, request, destination) {
		return destination
	}
	domain := result.Domain()
	errors.LogInfo(ctx, "sniffed domain: ", domain)
	destination.Address = net.ParseAddress(domain)
	wireProtocol := result.Protocol()
	if composite, ok := result.(SnifferResultComposite); ok {
		wireProtocol = composite.ProtocolForDomainResult()
	}
	outbounds := session.OutboundsFromContext(ctx)
	outbound := outbounds[len(outbounds)-1]
	fakeDNS, hasPool := d.fdns.(dns.FakeDNSEngineRev0)
	isFakeIP := hasPool && fakeDNS.IsIPInIPPool(outbound.Target.Address)
	if request.RouteOnly && wireProtocol != "fakedns" && wireProtocol != "fakedns+others" && !isFakeIP {
		outbound.RouteTarget = destination
	} else {
		outbound.Target = destination
	}
	return destination
}

func sniffer(ctx context.Context, cReader *cachedReader, metadataOnly bool, network net.Network) (SniffResult, error) {
	sniffer := NewSniffer(ctx)

	metaresult, metadataErr := sniffer.SniffMetadata(ctx)

	if metadataOnly {
		return metaresult, metadataErr
	}

	payload := buf.NewWithSize(sniffPrefixLimit)
	defer payload.Release()

	contentResult, contentErr := func() (SniffResult, error) {
		cacheDeadline := 200 * time.Millisecond
		totalAttempt := 0
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
				cachingStartingTimeStamp := time.Now()
				err := cReader.Cache(payload, cacheDeadline)
				if err != nil {
					return nil, err
				}
				cachingTimeElapsed := time.Since(cachingStartingTimeStamp)
				cacheDeadline -= cachingTimeElapsed

				if !payload.IsEmpty() {
					result, err := sniffer.Sniff(ctx, payload.Bytes(), network)
					switch err {
					case common.ErrNoClue: // No Clue: protocol not matches, and sniffer cannot determine whether there will be a match or not
						totalAttempt++
					case protocol.ErrProtoNeedMoreData: // Protocol Need More Data: protocol matches, but need more data to complete sniffing
						// in this case, do not add totalAttempt(allow to read until timeout)
					default:
						return result, err
					}
				} else {
					totalAttempt++
				}
				if totalAttempt >= 2 || cacheDeadline <= 0 {
					return nil, errSniffingTimeout
				}
			}
		}
	}()
	if contentErr != nil && metadataErr == nil {
		return metaresult, nil
	}
	if contentErr == nil && metadataErr == nil {
		return CompositeResult(metaresult, contentResult), nil
	}
	return contentResult, contentErr
}

func (d *DefaultDispatcher) routedDispatch(ctx context.Context, link *transport.Link, destination net.Destination) {
	ctx, handler, err := d.selectOutbound(ctx, destination)
	if err != nil {
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}
	handler.Dispatch(ctx, link)
}

func (d *DefaultDispatcher) selectOutbound(ctx context.Context, destination net.Destination) (context.Context, outbound.Handler, error) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]

	var handler outbound.Handler

	routingLink := routing_session.AsRoutingContext(ctx)
	inTag := routingLink.GetInboundTag()
	isPickRoute := 0
	if forcedOutboundTag := session.GetForcedOutboundTagFromContext(ctx); forcedOutboundTag != "" {
		ctx = session.SetForcedOutboundTagToContext(ctx, "")
		if h := d.ohm.GetHandler(forcedOutboundTag); h != nil {
			isPickRoute = 1
			errors.LogInfo(ctx, "taking platform initialized detour [", forcedOutboundTag, "] for [", destination, "]")
			handler = h
		} else {
			errors.LogError(ctx, "non existing tag for platform initialized detour: ", forcedOutboundTag)
			return ctx, nil, errors.New("non existing tag for platform initialized detour: ", forcedOutboundTag)
		}
	} else if d.router != nil {
		if route, err := d.router.PickRoute(routingLink); err == nil {
			outTag := route.GetOutboundTag()
			if h := d.ohm.GetHandler(outTag); h != nil {
				isPickRoute = 2
				if route.GetRuleTag() == "" {
					errors.LogInfo(ctx, "taking detour [", outTag, "] for [", destination, "]")
				} else {
					errors.LogInfo(ctx, "Hit route rule: [", route.GetRuleTag(), "] so taking detour [", outTag, "] for [", destination, "]")
				}
				handler = h
			} else {
				errors.LogWarning(ctx, "non existing outTag: ", outTag)
				return ctx, nil, errors.New("non existing outTag: ", outTag)
			}
		} else {
			if err != common.ErrNoClue {
				errors.LogErrorInner(ctx, err, "failed to pick route for ", destination)
			}
			errors.LogInfo(ctx, "default route for ", destination)
		}
	}

	if handler == nil {
		handler = d.ohm.GetDefaultHandler()
	}

	if handler == nil {
		errors.LogInfo(ctx, "default outbound handler not exist")
		return ctx, nil, errors.New("default outbound handler not exist")
	}

	ob.Tag = handler.Tag()
	if message := log.AccessMessageFromContext(ctx); message != nil {
		accessMessage := *message
		if tag := handler.Tag(); tag != "" {
			if inTag == "" {
				accessMessage.Detour = tag
			} else if isPickRoute == 1 {
				accessMessage.Detour = inTag + " ==> " + tag
			} else if isPickRoute == 2 {
				accessMessage.Detour = inTag + " -> " + tag
			} else {
				accessMessage.Detour = inTag + " >> " + tag
			}
		}
		log.Record(&accessMessage)
	}

	return ctx, handler, nil
}
