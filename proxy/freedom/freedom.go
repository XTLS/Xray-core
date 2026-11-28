package freedom

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

var (
	useSplice               atomic.Bool
	allNetworks             [8]bool
	defaultBlockPrivateRule *Firewall
	defaultBlockAllRule     *Firewall
)

var http403response = http.Response{
	StatusCode: 403,
	ProtoMajor: 1,
	ProtoMinor: 1,
	Header: http.Header{
		"Connection":    {"close"},
		"Cache-Control": {"max-age=3600, public"},
	},
}

func reloadEnvSettings() error {
	const defaultFlagValue = "NOT_DEFINED_AT_ALL"
	value := platform.NewEnvFlag(platform.UseFreedomSplice).GetValue(func() string { return defaultFlagValue })
	enabled := false
	switch value {
	case defaultFlagValue, "auto", "enable":
		enabled = true
	}
	useSplice.Store(enabled)
	return nil
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		h := new(Handler)
		if streamSettings, ok := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig); ok && streamSettings.SocketSettings != nil {
			h.resolveStrategy = streamSettings.SocketSettings.DomainStrategy
			h.usesDialerProxy = len(streamSettings.SocketSettings.DialerProxy) > 0
		}
		if err := core.RequireFeatures(ctx, func(pm policy.Manager) error {
			return h.Init(config.(*Config), pm)
		}); err != nil {
			return nil, err
		}
		return h, nil
	}))

	platform.RegisterEnvReload(reloadEnvSettings)

	for i := range allNetworks {
		allNetworks[i] = true
	}

	defaultBlockPrivateRule = &Firewall{
		action:   RuleAction_Block,
		network:  allNetworks,
		ip:       geodata.GetPrivateIPMatcher(),
		logLevel: log.Severity_Warning.Enum(),
	}

	defaultBlockAllRule = &Firewall{
		action:   RuleAction_Block,
		network:  allNetworks,
		logLevel: log.Severity_Warning.Enum(),
	}
}

type Firewall struct {
	action   RuleAction
	network  [8]bool
	port     net.MemoryPortList
	ip       geodata.IPMatcher
	delay    *Range
	logLevel *log.Severity
	reply    []byte
}

// Handler handles Freedom connections.
type Handler struct {
	policyManager   policy.Manager
	config          *Config
	firewall        []*Firewall
	resolveStrategy internet.DomainStrategy
	usesDialerProxy bool
}

func buildRule(config *FirewallConfig) (*Firewall, error) {
	rule := &Firewall{
		action:   config.GetAction(),
		delay:    config.GetDelay(),
		logLevel: config.LogLevel,
	}

	if config.Reply != nil {
		switch config.Reply.Type {
		case "", "none":
		case "http":
			var data bytes.Buffer
			common.Must(http403response.Write(&data))
			rule.reply = data.Bytes()
		case "custom":
			rule.reply = config.Reply.CustomResponseData
		default:
			return nil, errors.New("unknown firewall reply: " + config.Reply.Type)
		}
	}

	if len(config.Networks) == 0 {
		rule.network = allNetworks
	} else {
		for _, network := range config.Networks {
			rule.network[int(network)] = true
		}
	}

	if config.PortList != nil {
		rule.port = net.PortListFromProto(config.PortList)
	}

	if len(config.Ip) > 0 {
		matcher, err := geodata.IPReg.BuildIPMatcher(config.Ip)
		if err != nil {
			return nil, err
		}
		rule.ip = matcher
	}

	return rule, nil
}

func (r *Firewall) matchNetwork(network net.Network) bool {
	return r.network[int(network)]
}

func (r *Firewall) matchPort(port net.Port) bool {
	if len(r.port) == 0 {
		return true
	}
	return r.port.Contains(port)
}

func (r *Firewall) matchIP(addr net.Address) bool {
	if r.ip == nil {
		return true
	}
	return addr != nil && addr.Family().IsIP() && r.ip.Match(addr.IP())
}

func (r *Firewall) Apply(network net.Network, address net.Address, port net.Port) bool {
	if !r.matchNetwork(network) {
		return false
	}
	if !r.matchPort(port) {
		return false
	}
	return r.matchIP(address)
}

func getDefaultRule(inbound *session.Inbound) *Firewall {
	if inbound == nil {
		return nil
	}
	switch inbound.Name {
	case "vless-reverse":
		return defaultBlockAllRule
	case "vless", "vmess", "trojan", "hysteria", "wireguard", "masque":
		return defaultBlockPrivateRule
	default:
		if strings.HasPrefix(inbound.Name, "shadowsocks") {
			return defaultBlockPrivateRule
		}
	}
	return nil
}

func (h *Handler) matchRule(network net.Network, address net.Address, port net.Port, defaultRule *Firewall) *Firewall {
	for _, rule := range h.firewall {
		if rule.Apply(network, address, port) {
			return rule
		}
	}
	if defaultRule != nil && defaultRule.Apply(network, address, port) {
		return defaultRule
	}
	return nil
}

// Init initializes the Handler with necessary parameters.
func (h *Handler) Init(config *Config, pm policy.Manager) error {
	h.config = config
	h.policyManager = pm
	if h.usesDialerProxy { // freedom is not the final outbound, firewall does not apply
		if len(config.Firewall) > 0 {
			errors.LogWarning(context.Background(), `The "firewall" setting is ignored when "sockopt.dialerProxy" is set, since freedom is not the final outbound.`)
		}
		return nil
	}
	h.firewall = make([]*Firewall, 0, len(config.Firewall))
	for _, rc := range config.Firewall {
		rule, err := buildRule(rc)
		if err != nil {
			return errors.New("failed to build firewall rule").Base(err)
		}
		h.firewall = append(h.firewall, rule)
	}
	return nil
}

func (h *Handler) policy() policy.Session {
	p := h.policyManager.ForLevel(h.config.UserLevel)
	return p
}

func (r *Firewall) blockDuration() time.Duration {
	min := uint64(30)
	max := uint64(90)
	if r.delay != nil {
		min = r.delay.Min
		max = r.delay.Max
	}
	span := max - min
	if max < min {
		span = min - max
	}
	return time.Duration(min+uint64(dice.Roll(int(span+1)))) * time.Second
}

func (r *Firewall) log(ctx context.Context, msg ...interface{}) {
	level := log.Severity_Info
	if r.logLevel != nil {
		level = *r.logLevel
	}
	switch level {
	case log.Severity_Debug:
		errors.LogDebug(ctx, msg...)
	case log.Severity_Info:
		errors.LogInfo(ctx, msg...)
	case log.Severity_Warning:
		errors.LogWarning(ctx, msg...)
	case log.Severity_Error:
		errors.LogError(ctx, msg...)
	}
}

func (h *Handler) blackhole(ctx context.Context, input buf.Reader, output buf.Writer, rule *Firewall, dest *net.Destination) error {
	delay := rule.blockDuration()
	rule.log(ctx, "target blocked by a firewall rule: ", *dest, ", blackholing connection for ", delay)
	defer common.Close(output)
	if len(rule.reply) > 0 {
		mbc := buf.MultiBufferContainer{}
		common.Must2(mbc.Write(rule.reply))
		output.WriteMultiBuffer(mbc.MultiBuffer)
		// Sleep a little here to make sure the reply is sent to client.
		time.Sleep(time.Second)
	}
	done := make(chan struct{})
	go func() { // a DispatchLink inbound's reader ignores Interrupt, so don't wait for this copy
		_ = buf.Copy(input, buf.Discard)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(delay):
		common.Interrupt(input)
		common.Interrupt(output)
		rule.log(ctx, "closed blackholed connection to blocked target: ", *dest)
	}
	return nil
}

func isValidAddress(addr *net.IPOrDomain) bool {
	if addr == nil {
		return false
	}

	a := addr.AsAddress()
	return a != net.AnyIP && a != net.AnyIPv6
}

// Process implements proxy.Outbound.
func (h *Handler) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	return h.process(ctx, link, dialer, nil)
}

func (h *Handler) DialNative(ctx context.Context, dialer internet.Dialer) (net.Conn, error) {
	outbounds := session.OutboundsFromContext(ctx)
	target := outbounds[len(outbounds)-1].Target
	if target.Network != net.Network_TCP && target.Network != net.Network_UDP {
		return nil, routing.ErrNativeDialUnsupported
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var conn net.Conn
	err := h.process(ctx, nil, dialer, &conn)
	return conn, err
}

func (h *Handler) process(ctx context.Context, link *transport.Link, dialer internet.Dialer, native *net.Conn) error {
	reject := func(rule *Firewall, dest *net.Destination) error {
		if native != nil {
			delay := rule.blockDuration()
			rule.log(ctx, "target blocked by a firewall rule: ", *dest, ", blackholing connection for ", delay)
			if len(rule.reply) > 0 {
				delay += time.Second
			}
			lifetime, cancel := context.WithTimeout(context.Background(), delay)
			*native = &blockedConn{reply: bytes.NewReader(rule.reply), packet: dest.Network == net.Network_UDP, lifetime: lifetime, cancel: cancel}
			return nil
		}
		return h.blackhole(ctx, link.Reader, link.Writer, rule, dest)
	}
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified.")
	}
	ob.Name = "freedom"
	ob.CanSpliceCopy = 1

	if !h.usesDialerProxy && len(h.firewall) > 0 {
		rule := h.firewall[0]
		if rule.action == RuleAction_Block && rule.network == allNetworks && len(rule.port) == 0 && rule.ip == nil {
			return reject(rule, &ob.Target)
		}
	}
	inbound := session.InboundFromContext(ctx)
	var defaultRule *Firewall
	if !h.usesDialerProxy { // freedom is not the final outbound, firewall does not apply (and the domain is not resolved)
		defaultRule = getDefaultRule(inbound)
	}

	destination := ob.Target
	dialer.SetOutboundGateway(ctx, ob)
	outGateway := ob.Gateway
	UDPOverride := net.UDPDestination(nil, 0)
	if h.config.DestinationOverride != nil {
		server := h.config.DestinationOverride.Server
		if isValidAddress(server.Address) {
			destination.Address = server.Address.AsAddress()
			UDPOverride.Address = destination.Address
		}
		if server.Port != 0 {
			destination.Port = net.Port(server.Port)
			UDPOverride.Port = destination.Port
		}
	}

	if h.resolveStrategy.HasStrategy() && session.SkipDNSResolveFromContext(ctx) {
		errors.LogInfo(ctx, "DNS-origin connection to ", destination, " may recursively resolve with sockopt.domainStrategy ", h.resolveStrategy)
	}

	var conn stat.Connection
	var blockedDest *net.Destination
	var blockedRule *Firewall
	err := retry.ExponentialBackoffContext(ctx, 5, 100).On(func() error {
		if destination.Address.Family().IsDomain() {
			if defaultRule != nil || len(h.firewall) > 0 {
				if strategy := h.resolveStrategy; strategy.HasStrategy() {
					ips, err := internet.LookupForIP(destination.Address.Domain(), strategy, outGateway)
					if err != nil { // non-force may still dial with system DNS
						errors.LogInfoInner(ctx, err, "failed to get IP address for domain ", destination.Address.Domain())
						if strategy.ForceIP() {
							return err // retry
						}
					}
					for _, ip := range ips {
						if addr := net.IPAddress(ip); addr != nil {
							if rule := h.matchRule(destination.Network, addr, destination.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
								blockedDest = &destination
								blockedDest.Address = addr
								blockedRule = rule
								return nil
							}
						}
					}
				} else {
					addrs, err := net.DefaultResolver.LookupIPAddr(ctx, destination.Address.Domain())
					if err != nil { // dialer may retry DNS
						errors.LogInfoInner(ctx, err, "failed to get IP address for domain ", destination.Address.Domain())
					}
					for _, addr := range addrs {
						if ipAddr := net.IPAddress(addr.IP); ipAddr != nil {
							if rule := h.matchRule(destination.Network, ipAddr, destination.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
								blockedDest = &destination
								blockedDest.Address = ipAddr
								blockedRule = rule
								return nil
							}
						}
					}
				}
			}
		} else {
			if rule := h.matchRule(destination.Network, destination.Address, destination.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
				blockedDest = &destination
				blockedRule = rule
				return nil
			}
		}

		rawConn, err := dialer.Dial(ctx, destination)
		if err != nil {
			return err
		}

		conn = rawConn
		return nil
	})
	if err != nil {
		return errors.New("failed to open connection to ", destination).Base(err)
	}
	if blockedDest != nil {
		return reject(blockedRule, blockedDest)
	}
	if destination.Address.Family().IsDomain() && (defaultRule != nil || len(h.firewall) > 0) {
		// pre-check may fail or dialer may select another IP
		remoteDest := net.DestinationFromAddr(conn.RemoteAddr())
		if rule := h.matchRule(remoteDest.Network, remoteDest.Address, remoteDest.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
			conn.Close()
			return reject(rule, &remoteDest)
		}
	}

	errors.LogInfo(ctx, "connection opened to ", destination, ", local endpoint ", conn.LocalAddr(), ", remote endpoint ", conn.RemoteAddr())
	if native != nil {
		timeouts := h.policy().Timeouts
		fragment := destination.Network == net.Network_TCP && h.config.Fragment != nil
		packetCodec := destination.Network == net.Network_UDP &&
			(len(h.config.Noises) != 0 || defaultRule != nil || len(h.firewall) != 0)
		if fragment || packetCodec {
			paceCtx, stop := context.WithCancel(context.Background())
			endpoint := &pacedConn{Conn: conn, stop: stop}
			if packetCodec {
				*native = proxy.NewOutboundDatagram(endpoint, &transport.Link{
					Reader: NewPacketReader(conn, h, defaultRule, UDPOverride, destination),
					Writer: h.packetWriter(ctx, conn, defaultRule, UDPOverride, destination, outGateway, paceCtx.Done()),
				}, timeouts)
				return nil
			}
			endpoint.fragment = h.fragmentWriter(ctx, conn, paceCtx.Done())
			conn = endpoint
		}
		*native = proxy.WithOutboundPolicy(conn, timeouts)
		return nil
	}
	defer conn.Close()
	input, output := link.Reader, link.Writer

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}

	plcy := h.policy()
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, plcy.Timeouts.ConnectionIdle)

	requestDone := func() error {
		defer timer.SetTimeout(plcy.Timeouts.DownlinkOnly)

		var writer buf.Writer
		if destination.Network == net.Network_TCP {
			if h.config.Fragment != nil {
				writer = buf.NewWriter(h.fragmentWriter(ctx, conn, nil))
			} else {
				writer = buf.NewWriter(conn)
			}
		} else {
			writer = h.packetWriter(ctx, conn, defaultRule, UDPOverride, destination, outGateway, nil)
		}

		if err := buf.Copy(input, writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to process request").Base(err)
		}

		return nil
	}

	responseDone := func() error {
		defer timer.SetTimeout(plcy.Timeouts.UplinkOnly)
		if destination.Network == net.Network_TCP && useSplice.Load() && proxy.IsRAWTransportWithoutSecurity(conn) { // it would be tls conn in special use case of MITM, we need to let link handle traffic
			var writeConn net.Conn
			var inTimer *signal.ActivityTimer
			if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Conn != nil {
				writeConn = inbound.Conn
				inTimer = inbound.Timer
			}
			return proxy.CopyRawConnIfExist(ctx, conn, writeConn, link.Writer, timer, inTimer)
		}
		var reader buf.Reader
		if destination.Network == net.Network_TCP {
			reader = buf.NewReader(conn)
		} else {
			reader = NewPacketReader(conn, h, defaultRule, UDPOverride, destination)
		}
		if err := buf.Copy(reader, output, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to process response").Base(err)
		}
		return nil
	}

	if newCtx != nil {
		ctx = newCtx
	}

	if err := task.Run(ctx, requestDone, task.OnSuccess(responseDone, task.Close(output))); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

// blockedConn has no remote socket. It only delivers a configured rejection.
type blockedConn struct {
	mu       sync.Mutex
	reply    *bytes.Reader
	packet   bool
	lifetime context.Context
	cancel   context.CancelFunc
}

func (c *blockedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	if c.lifetime.Err() == nil && c.reply.Len() != 0 {
		n, err := c.reply.Read(p)
		if c.packet {
			c.reply.Reset(nil)
		}
		c.mu.Unlock()
		return n, err
	}
	c.mu.Unlock()
	<-c.lifetime.Done()
	return 0, io.EOF
}

func (c *blockedConn) Write(p []byte) (int, error) {
	if c.lifetime.Err() != nil {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func (c *blockedConn) Close() error {
	c.cancel()
	return nil
}

func (*blockedConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*blockedConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*blockedConn) SetDeadline(time.Time) error      { return nil }
func (*blockedConn) SetReadDeadline(time.Time) error  { return nil }
func (*blockedConn) SetWriteDeadline(time.Time) error { return nil }

func NewPacketReader(conn net.Conn, h *Handler, defaultRule *Firewall, UDPOverride net.Destination, DialDest net.Destination) buf.Reader {
	iConn := conn
	statConn, ok := iConn.(*stat.CounterConnection)
	if ok {
		iConn = statConn.Connection
	}
	var counter stats.Counter
	if statConn != nil {
		counter = statConn.ReadCounter
	}
	if c, ok := iConn.(*net.PacketConnWrapper); ok {
		isOverridden := false
		if UDPOverride.Address != nil || UDPOverride.Port != 0 {
			isOverridden = true
		}

		return &PacketReader{
			PacketConnWrapper: c,
			Counter:           counter,
			Handler:           h,
			DefaultRule:       defaultRule,
			IsOverridden:      isOverridden,
			InitUnchangedAddr: DialDest.Address,
			InitChangedAddr:   net.DestinationFromAddr(conn.RemoteAddr()).Address,
		}
	}
	return &buf.PacketReader{Reader: conn}
}

type PacketReader struct {
	*net.PacketConnWrapper
	stats.Counter
	Handler           *Handler
	DefaultRule       *Firewall
	IsOverridden      bool
	InitUnchangedAddr net.Address
	InitChangedAddr   net.Address
}

func (r *PacketReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b := buf.New()
	b.Resize(0, buf.Size)
	for {
		n, d, err := r.PacketConnWrapper.ReadFrom(b.Bytes())
		if err != nil {
			b.Release()
			return nil, err
		}
		udpAddr := d.(*net.UDPAddr)
		sourceAddr := net.IPAddress(udpAddr.IP)
		if rule := r.Handler.matchRule(net.Network_UDP, sourceAddr, net.Port(udpAddr.Port), r.DefaultRule); rule != nil && rule.action == RuleAction_Block {
			continue
		}
		b.Resize(0, int32(n))

		// if udp dest addr is changed, we are unable to get the correct src addr
		// so we don't attach src info to udp packet, break cone behavior, assuming the dial dest is the expected scr addr
		if !r.IsOverridden {
			if r.InitChangedAddr == sourceAddr {
				sourceAddr = r.InitUnchangedAddr
			}
			b.UDP = &net.Destination{
				Address: sourceAddr,
				Port:    net.Port(udpAddr.Port),
				Network: net.Network_UDP,
			}
		}
		if r.Counter != nil {
			r.Counter.Add(int64(n))
		}
		return buf.MultiBuffer{b}, nil
	}
}

// DialDest means the dial target used in the dialer when creating conn
func NewPacketWriter(conn net.Conn, h *Handler, defaultRule *Firewall, UDPOverride net.Destination, DialDest net.Destination, outGateway net.Address) buf.Writer {
	iConn := conn
	statConn, ok := iConn.(*stat.CounterConnection)
	if ok {
		iConn = statConn.Connection
	}
	var counter stats.Counter
	if statConn != nil {
		counter = statConn.WriteCounter
	}
	if c, ok := iConn.(*net.PacketConnWrapper); ok {
		// If DialDest is a domain, it will be resolved in dialer
		// check this behavior and add it to map
		resolvedUDPAddr := utils.NewTypedSyncMap[string, net.Address]()
		if DialDest.Address.Family().IsDomain() {
			resolvedUDPAddr.Store(DialDest.Address.Domain(), net.DestinationFromAddr(conn.RemoteAddr()).Address)
		}
		return &PacketWriter{
			PacketConnWrapper: c,
			Counter:           counter,
			Handler:           h,
			DefaultRule:       defaultRule,
			UDPOverride:       UDPOverride,
			ResolvedUDPAddr:   resolvedUDPAddr,
			OutGateway:        outGateway,
		}
	}
	return &buf.SequentialWriter{Writer: conn}
}

type PacketWriter struct {
	*net.PacketConnWrapper
	stats.Counter
	*Handler
	DefaultRule *Firewall
	UDPOverride net.Destination

	// Dest of udp packets might be a domain, we will resolve them to IP
	// But resolver will return a random one if the domain has many IPs
	// Resulting in these packets being sent to many different IPs randomly
	// So, cache and keep the resolve result
	ResolvedUDPAddr *utils.TypedSyncMap[string, net.Address]
	OutGateway      net.Address
}

func (w *PacketWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for {
		mb2, b := buf.SplitFirst(mb)
		mb = mb2
		if b == nil {
			break
		}
		var n int
		var err error
		if b.UDP != nil {
			if w.UDPOverride.Address != nil {
				b.UDP.Address = w.UDPOverride.Address
			}
			if w.UDPOverride.Port != 0 {
				b.UDP.Port = w.UDPOverride.Port
			}
			if b.UDP.Address.Family().IsDomain() {
				if ip, ok := w.ResolvedUDPAddr.Load(b.UDP.Address.Domain()); ok {
					b.UDP.Address = ip
				} else {
					shouldUseSystemResolver := true
					if strategy := w.Handler.resolveStrategy; strategy.HasStrategy() {
						ips, err := internet.LookupForIP(b.UDP.Address.Domain(), strategy, w.OutGateway)
						if err != nil {
							// drop packet if resolve failed when forceIP
							if strategy.ForceIP() {
								b.Release()
								continue
							}
						} else {
							ip = net.IPAddress(ips[dice.Roll(len(ips))])
							shouldUseSystemResolver = false
						}
					}
					if shouldUseSystemResolver {
						udpAddr, err := net.ResolveUDPAddr("udp", b.UDP.NetAddr())
						if err != nil {
							b.Release()
							continue
						} else {
							ip = net.IPAddress(udpAddr.IP)
						}
					}
					if ip != nil {
						b.UDP.Address, _ = w.ResolvedUDPAddr.LoadOrStore(b.UDP.Address.Domain(), ip)
					}
				}
			}
			if rule := w.matchRule(net.Network_UDP, b.UDP.Address, b.UDP.Port, w.DefaultRule); rule != nil && rule.action == RuleAction_Block {
				b.Release()
				continue
			}
			destAddr := b.UDP.RawNetAddr()
			if destAddr == nil {
				b.Release()
				continue
			}
			n, err = w.PacketConnWrapper.WriteTo(b.Bytes(), destAddr)
		} else {
			n, err = w.PacketConnWrapper.Write(b.Bytes())
		}
		b.Release()
		if err != nil {
			buf.ReleaseMulti(mb)
			return err
		}
		if w.Counter != nil {
			w.Counter.Add(int64(n))
		}
	}
	return nil
}

func (h *Handler) fragmentWriter(ctx context.Context, conn net.Conn, done <-chan struct{}) *FragmentWriter {
	f := h.config.Fragment
	errors.LogDebug(ctx, "FRAGMENT", f.PacketsFrom, f.PacketsTo, f.LengthMin, f.LengthMax,
		f.IntervalMin, f.IntervalMax, f.MaxSplitMin, f.MaxSplitMax)
	return &FragmentWriter{fragment: f, writer: conn, done: done}
}

func (h *Handler) packetWriter(ctx context.Context, conn net.Conn, defaultRule *Firewall, override, dest net.Destination, gateway net.Address, done <-chan struct{}) buf.Writer {
	writer := NewPacketWriter(conn, h, defaultRule, override, dest, gateway)
	if h.config.Noises == nil {
		return writer
	}
	errors.LogDebug(ctx, "NOISE", h.config.Noises)
	return &NoisePacketWriter{
		Writer: writer, noises: h.config.Noises, firstWrite: true,
		UDPOverride: override, remoteAddr: net.DestinationFromAddr(conn.RemoteAddr()).Address,
		done: done,
	}
}

type pacedConn struct {
	net.Conn
	stop     context.CancelFunc
	mu       sync.Mutex
	fragment *FragmentWriter
}

func (c *pacedConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

func (c *pacedConn) Write(p []byte) (int, error) {
	if c.fragment == nil {
		return c.Conn.Write(p)
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	// Preserve the chunk boundaries that the linked writer uses to select packets.
	written := 0
	for len(p) > 0 {
		chunk := min(len(p), buf.Size)
		n, err := c.fragment.Write(p[:chunk])
		written += n
		if err != nil {
			return written, err
		}
		if n != chunk {
			return written, io.ErrShortWrite
		}
		p = p[chunk:]
	}
	return written, nil
}

// Only a native socket owner cancels pacing explicitly on close.
func waitPacing(done <-chan struct{}, delay time.Duration) error {
	if done == nil {
		time.Sleep(delay)
		return nil
	}
	select {
	case <-done:
		return io.ErrClosedPipe
	default:
	}
	if delay == 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-done:
		return io.ErrClosedPipe
	case <-timer.C:
		return nil
	}
}

type NoisePacketWriter struct {
	buf.Writer
	noises      []*Noise
	firstWrite  bool
	UDPOverride net.Destination
	remoteAddr  net.Address
	done        <-chan struct{}
}

// MultiBuffer writer with Noise before first packet
func (w *NoisePacketWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.firstWrite {
		w.firstWrite = false
		// Do not send Noise for dns requests(just to be safe)
		if w.UDPOverride.Port == 53 {
			return w.Writer.WriteMultiBuffer(mb)
		}
		var noise []byte
		var err error
		if w.remoteAddr.Family().IsDomain() {
			panic("impossible, remoteAddr is always IP")
		}
		for _, n := range w.noises {
			switch n.ApplyTo {
			case "ipv4":
				if w.remoteAddr.Family().IsIPv6() {
					continue
				}
			case "ipv6":
				if w.remoteAddr.Family().IsIPv4() {
					continue
				}
			case "ip":
			default:
				panic("unreachable, applyTo is ip/ipv4/ipv6")
			}
			// User input string or base64 encoded string or hex string
			if n.Packet != nil {
				noise = n.Packet
			} else {
				// Random noise
				noise, err = GenerateRandomBytes(crypto.RandBetween(int64(n.LengthMin),
					int64(n.LengthMax)))
			}
			if err != nil {
				buf.ReleaseMulti(mb)
				return err
			}
			err = w.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(noise)})
			if err != nil {
				buf.ReleaseMulti(mb)
				return err
			}

			if n.DelayMin != 0 || n.DelayMax != 0 {
				delay := time.Duration(crypto.RandBetween(int64(n.DelayMin), int64(n.DelayMax))) * time.Millisecond
				if err := waitPacing(w.done, delay); err != nil {
					buf.ReleaseMulti(mb)
					return err
				}
			}
		}

	}
	return w.Writer.WriteMultiBuffer(mb)
}

type FragmentWriter struct {
	fragment *Fragment
	writer   io.Writer
	count    uint64
	done     <-chan struct{}
}

func (f *FragmentWriter) Write(b []byte) (int, error) {
	f.count++

	if f.fragment.PacketsFrom == 0 && f.fragment.PacketsTo == 1 {
		if f.count != 1 || len(b) <= 5 || b[0] != 22 {
			return f.writer.Write(b)
		}
		recordLen := 5 + ((int(b[3]) << 8) | int(b[4]))
		if len(b) < recordLen { // maybe already fragmented somehow
			return f.writer.Write(b)
		}
		data := b[5:recordLen]
		buff := make([]byte, 2048)
		var hello []byte
		maxSplit := crypto.RandBetween(int64(f.fragment.MaxSplitMin), int64(f.fragment.MaxSplitMax))
		var splitNum int64
		for from := 0; ; {
			to := from + int(crypto.RandBetween(int64(f.fragment.LengthMin), int64(f.fragment.LengthMax)))
			splitNum++
			if to > len(data) || (maxSplit > 0 && splitNum >= maxSplit) {
				to = len(data)
			}
			l := to - from
			if 5+l > len(buff) {
				buff = make([]byte, 5+l)
			}
			copy(buff[:3], b)
			copy(buff[5:], data[from:to])
			from = to
			buff[3] = byte(l >> 8)
			buff[4] = byte(l)
			if f.fragment.IntervalMax == 0 { // combine fragmented tlshello if interval is 0
				hello = append(hello, buff[:5+l]...)
			} else {
				_, err := f.writer.Write(buff[:5+l])
				delay := time.Duration(crypto.RandBetween(int64(f.fragment.IntervalMin), int64(f.fragment.IntervalMax))) * time.Millisecond
				pacingErr := waitPacing(f.done, delay)
				if err != nil {
					return 0, err
				}
				if pacingErr != nil {
					return 0, pacingErr
				}
			}
			if from == len(data) {
				if len(hello) > 0 {
					_, err := f.writer.Write(hello)
					if err != nil {
						return 0, err
					}
				}
				if len(b) > recordLen {
					n, err := f.writer.Write(b[recordLen:])
					if err != nil {
						return recordLen + n, err
					}
				}
				return len(b), nil
			}
		}
	}

	if f.fragment.PacketsFrom != 0 && (f.count < f.fragment.PacketsFrom || f.count > f.fragment.PacketsTo) {
		return f.writer.Write(b)
	}
	maxSplit := crypto.RandBetween(int64(f.fragment.MaxSplitMin), int64(f.fragment.MaxSplitMax))
	var splitNum int64
	for from := 0; ; {
		to := from + int(crypto.RandBetween(int64(f.fragment.LengthMin), int64(f.fragment.LengthMax)))
		splitNum++
		if to > len(b) || (maxSplit > 0 && splitNum >= maxSplit) {
			to = len(b)
		}
		n, err := f.writer.Write(b[from:to])
		from += n
		if err != nil {
			return from, err
		}
		delay := time.Duration(crypto.RandBetween(int64(f.fragment.IntervalMin), int64(f.fragment.IntervalMax))) * time.Millisecond
		if err := waitPacing(f.done, delay); err != nil {
			return from, err
		}
		if from >= len(b) {
			return from, nil
		}
	}
}

func GenerateRandomBytes(n int64) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	// Note that err == nil only if we read len(b) bytes.
	if err != nil {
		return nil, err
	}

	return b, nil
}
