package wireguard

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"golang.zx2c4.com/wireguard/device"
)

type Handler struct {
	p policy.Manager

	canup *atomic.Bool
	tnet  *Net
	bind  *bind
	dev   *device.Device
	ipc   string
	mu    sync.Mutex
}

func NewClient(ctx context.Context, conf *DeviceConfig) (*Handler, error) {
	v := core.MustFromContext(ctx)
	p := v.GetFeature(policy.ManagerType()).(policy.Manager)
	d := v.GetFeature(dns.ClientType()).(dns.Client)

	streamSettings := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig)
	tag := session.FullHandlerFromContext(ctx).Tag()
	var uplinkCounter stats.Counter
	var downlinkCounter stats.Counter
	if len(tag) > 0 && p.ForSystem().Stats.OutboundUplink {
		statsManager := v.GetFeature(stats.ManagerType()).(stats.Manager)
		name := "outbound>>>" + tag + ">>>traffic>>>uplink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			uplinkCounter = c
		}
	}
	if len(tag) > 0 && p.ForSystem().Stats.OutboundDownlink {
		statsManager := v.GetFeature(stats.ManagerType()).(stats.Manager)
		name := "outbound>>>" + tag + ">>>traffic>>>downlink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			downlinkCounter = c
		}
	}

	if len(conf.Peers) == 0 {
		return nil, errors.New("empty peers")
	}
	for _, peer := range conf.Peers {
		if peer.PublicKey == "" {
			return nil, errors.New("peer without publickey")
		}
		if peer.Endpoint == "" {
			return nil, errors.New("peer without endpoint")
		}
	}

	localAddresses := make([]netip.Addr, 0, len(conf.Endpoint))
	for _, localaddress := range conf.Endpoint {
		addr, err := netip.ParseAddr(localaddress)
		if err == nil {
			localAddresses = append(localAddresses, addr)
			continue
		}
		prefix, err := netip.ParsePrefix(localaddress)
		if err == nil {
			localAddresses = append(localAddresses, prefix.Addr())
			continue
		}
		return nil, err
	}

	dns := conf.DNS
	if len(dns) == 0 {
		dns = []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"}
	}
	dnses := make([]netip.Addr, 0, len(dns))
	for _, dns := range dns {
		dnses = append(dnses, netip.MustParseAddr(dns))
	}

	kernelTunSupported, err := KernelTunSupported()
	if err != nil {
		errors.LogWarningInner(context.Background(), err, "Failed to check kernel TUN support")
	}
	var tun tun.Device
	var tnet *Net
	if !conf.NoKernelTun && kernelTunSupported {
		errors.LogWarning(context.Background(), "Using kernel TUN")
		tun, tnet, err = createKernelTun(localAddresses, dnses, int(conf.Mtu))
	} else {
		errors.LogWarning(context.Background(), "Using built-in TCP/IP stack")
		tun, tnet, err = CreateNetTUN(localAddresses, dnses, int(conf.Mtu), nil)
	}
	if err != nil {
		return nil, err
	}

	blockup := newblockup(tun)
	bind := &bind{}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			log.Record(&log.GeneralMessage{
				Severity: log.Severity_Debug,
				Content:  fmt.Sprintf(format, args...),
			})
		},
		Errorf: func(format string, args ...any) {
			log.Record(&log.GeneralMessage{
				Severity: log.Severity_Error,
				Content:  fmt.Sprintf(format, args...),
			})
		},
	}
	dev := device.NewDevice(blockup, bind, logger)
	bind.ctx = context.Background()
	bind.resolveFunc = MakeResolveLocal(d, streamSettings)
	bind.listenFunc = func(ctx context.Context) (net.PacketConn, error) {
		dest, err := net.ParseDestination("udp:" + conf.Peers[0].Endpoint)
		if err != nil {
			return nil, err
		}
		var pktConn net.PacketConn
		if streamSettings.FinalMask != nil {
			conn, err := streamSettings.FinalMask.DialUDP(ctx, dest)
			if err != nil {
				return nil, errors.New("failed to dial to dest").Base(err)
			}
			pktConn = conn.(*net.PacketConnWrapper).PacketConn
		} else {
			conn, err := internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
			if err != nil {
				return nil, errors.New("failed to dial to dest").Base(err)
			}
			switch c := conn.(type) {
			case *net.PacketConnWrapper:
				pktConn = c.PacketConn
			case *cnc.Connection:
				pktConn = &internet.FakePacketConn{Conn: c}
			default:
				panic(reflect.TypeOf(c))
			}
		}
		if uplinkCounter != nil || downlinkCounter != nil {
			pktConn = &PacketCounterConnection{
				PacketConn:   pktConn,
				ReadCounter:  downlinkCounter,
				WriteCounter: uplinkCounter,
			}
		}
		return pktConn, nil
	}
	bind.downFunc = dev.Down
	bind.reserved = conf.Reserved
	var cfg strings.Builder
	cfg.WriteString("private_key=" + conf.SecretKey + "\n")
	for _, peer := range conf.Peers {
		cfg.WriteString("public_key=" + peer.PublicKey + "\n")
		if peer.PreSharedKey != "" {
			cfg.WriteString("preshared_key=" + peer.PreSharedKey + "\n")
		}
		cfg.WriteString("endpoint=" + peer.Endpoint + "\n")
		for _, ip := range peer.AllowedIps {
			cfg.WriteString("allowed_ip=" + ip + "\n")
		}
		if peer.KeepAlive != "" {
			cfg.WriteString("persistent_keepalive_interval=" + peer.KeepAlive + "\n")
		}
	}

	return &Handler{
		p: p,

		canup: blockup.canup,
		tnet:  tnet,
		bind:  bind,
		dev:   dev,
		ipc:   cfg.String(),
	}, nil
}

func (h *Handler) prepare(ctx context.Context, ob *session.Outbound, dialer internet.Dialer) error {
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	ob.Name = "wireguard"
	ob.CanSpliceCopy = 3
	dialer.SetOutboundGateway(ctx, ob)
	return h.up(ctx)
}

func (h *Handler) dialDestination(ctx context.Context, target net.Destination, timeout time.Duration) (net.Conn, error) {
	if target.Network == net.Network_TCP && timeout != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	conn, err := h.tnet.DialContext(ctx, target.Network.SystemString(), target.NetAddr())
	if err != nil {
		return nil, errors.New("failed to create ", target.Network, " connection").Base(err)
	}
	return conn, nil
}

// DialNative opens the application socket directly in the configured WireGuard stack.
func (h *Handler) DialNative(ctx context.Context, dialer internet.Dialer) (net.Conn, error) {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return nil, routing.ErrNativeDialUnsupported
	}
	ob := outbounds[len(outbounds)-1]
	switch ob.Target.Network {
	case net.Network_TCP, net.Network_UDP:
	default:
		return nil, routing.ErrNativeDialUnsupported
	}
	if err := h.prepare(ctx, ob, dialer); err != nil {
		return nil, err
	}
	timeouts := h.p.ForLevel(0).Timeouts
	conn, err := h.dialDestination(ctx, ob.Target, timeouts.Handshake)
	if err != nil {
		return nil, err
	}
	return proxy.WithOutboundPolicy(conn, timeouts), nil
}

// Process implements proxy.Outbound.Process.
func (h *Handler) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if err := h.prepare(ctx, ob, dialer); err != nil {
		return err
	}

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}

	sessionPolicy := h.p.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, sessionPolicy.Timeouts.ConnectionIdle)

	if newCtx != nil {
		ctx = newCtx
	}

	switch ob.Target.Network {
	case net.Network_TCP, net.Network_UDP:
	default:
		panic(ob.Target.Network)
	}
	dialCtx := ctx
	if ob.Target.Network != net.Network_TCP || sessionPolicy.Timeouts.Handshake == 0 {
		dialCtx = context.Background()
	}
	conn, err := h.dialDestination(dialCtx, ob.Target, sessionPolicy.Timeouts.Handshake)
	if err != nil {
		return err
	}
	defer conn.Close()

	var reader buf.Reader
	var writer buf.Writer
	if ob.Target.Network == net.Network_UDP {
		c := &UDPConnClient{
			PacketConn: conn.(*net.PacketConnWrapper).PacketConn,
			Dest:       conn.RemoteAddr().(*net.UDPAddr),
		}
		reader, writer = c, c
	} else {
		reader, writer = buf.NewReader(conn), buf.NewWriter(conn)
	}

	requestFunc := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
	}

	responseFunc := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return errors.New("connection ends").Base(err)
	}

	return nil
}

func (h *Handler) Close() (err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dev != nil {
		h.dev.Close()
		h.dev = nil
	}
	return nil
}

func (h *Handler) up(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dev == nil {
		return errors.New("closed")
	}
	h.bind.SetCtx(ctx)
	if !h.canup.Load() {
		h.canup.Store(true)
	}
	if len(h.ipc) > 0 {
		if err := h.dev.IpcSet(h.ipc); err != nil {
			return err
		}
		h.ipc = ""
	}
	return h.dev.Up()
}

func MakeResolveLocal(d dns.Client, streamSettings *internet.MemoryStreamConfig) func(ctx context.Context, host string) (net.IP, error) {
	return func(ctx context.Context, host string) (net.IP, error) {
		if ip := net.ParseIP(host); ip != nil {
			return ip, nil
		}
		ips, err := lookupIPContext(ctx, d, host)
		if err != nil {
			return nil, err
		}
		got := ips
		if streamSettings.SocketSettings != nil {
			var got4, got6 []net.IP
			for _, ip := range ips {
				if ip.To4() != nil {
					got4 = append(got4, ip)
				} else {
					got6 = append(got6, ip)
				}
			}
			switch streamSettings.SocketSettings.DomainStrategy {
			case internet.DomainStrategy_AS_IS, internet.DomainStrategy_USE_IP, internet.DomainStrategy_FORCE_IP:
				got = ips
			case internet.DomainStrategy_USE_IP4, internet.DomainStrategy_FORCE_IP4:
				got = got4
			case internet.DomainStrategy_USE_IP6, internet.DomainStrategy_FORCE_IP6:
				got = got6
			case internet.DomainStrategy_USE_IP46, internet.DomainStrategy_FORCE_IP46:
				got = got4
				if len(got) == 0 {
					got = got6
				}
			case internet.DomainStrategy_USE_IP64, internet.DomainStrategy_FORCE_IP64:
				got = got6
				if len(got) == 0 {
					got = got4
				}
			}
			if len(got) == 0 {
				return nil, dns.ErrEmptyResponse
			}
		}
		return got[dice.Roll(len(got))], nil
	}
}

func lookupIPContext(ctx context.Context, d dns.Client, host string) ([]net.IP, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type result struct {
		ips []net.IP
		err error
	}
	done := make(chan result, 1)
	go func() {
		ips, _, err := d.LookupIP(host, dns.IPOption{IPv4Enable: true, IPv6Enable: true})
		done <- result{ips, err}
	}()
	select {
	case r := <-done:
		return r.ips, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type UDPConnClient struct {
	net.PacketConn
	Dest *net.UDPAddr
}

func (c *UDPConnClient) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b := buf.New()
	b.Resize(0, buf.Size)
	n, addr, err := c.PacketConn.ReadFrom(b.Bytes())
	if err != nil {
		b.Release()
		return nil, err
	}
	b.Resize(0, int32(n))

	b.UDP = &net.Destination{
		Address: net.IPAddress(addr.(*net.UDPAddr).IP),
		Port:    net.Port(addr.(*net.UDPAddr).Port),
		Network: net.Network_UDP,
	}

	return buf.MultiBuffer{b}, nil
}

func (c *UDPConnClient) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for i, b := range mb {
		dst := c.Dest
		if b.UDP != nil {
			if b.UDP.Address.Family().IsDomain() {
				if b.UDP.Port != net.Port(dst.Port) {
					dst = &net.UDPAddr{IP: dst.IP, Port: int(b.UDP.Port)}
				}
			} else {
				dst = b.UDP.RawNetAddr().(*net.UDPAddr)
			}
		}
		_, err := c.PacketConn.WriteTo(b.Bytes(), dst)
		if err != nil {
			buf.ReleaseMulti(mb[i:])
			return err
		}
		b.Release()
	}
	return nil
}

type PacketCounterConnection struct {
	net.PacketConn
	ReadCounter  stats.Counter
	WriteCounter stats.Counter
}

func (c *PacketCounterConnection) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, addr, err = c.PacketConn.ReadFrom(p)
	if err == nil && c.ReadCounter != nil {
		c.ReadCounter.Add(int64(n))
	}
	return
}

func (c *PacketCounterConnection) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	n, err = c.PacketConn.WriteTo(p, addr)
	if err == nil && c.WriteCounter != nil {
		c.WriteCounter.Add(int64(n))
	}
	return
}

type entry struct {
	saddr    []string
	deadline time.Time
}

type cache struct {
	running bool
	m       map[string]entry
	mu      sync.Mutex
}

func (c *cache) run() {
	if c.running {
		return
	}
	c.running = true
	if c.m == nil {
		c.m = make(map[string]entry)
	}
	go c.gc()
}

func (c *cache) gc() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for now := range ticker.C {
		c.mu.Lock()
		for key, entry := range c.m {
			if now.After(entry.deadline) {
				delete(c.m, key)
			}
		}
		if len(c.m) == 0 {
			c.running = false
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
	}
}

func (c *cache) LookupHost(host string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.run()
	if entry, ok := c.m[host]; ok {
		if time.Now().Before(entry.deadline) {
			return entry.saddr
		}
		delete(c.m, host)
	}
	return nil
}

func (c *cache) Cache(host string, saddr []string, ttl uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[host] = entry{
		saddr:    saddr,
		deadline: time.Now().Add(time.Second * time.Duration(ttl)),
	}
}

type blockup struct {
	tun.Device
	ch    chan tun.Event
	canup *atomic.Bool
}

func newblockup(t tun.Device) *blockup {
	ch := make(chan tun.Event, cap(t.Events()))
	canup := &atomic.Bool{}
	go func() {
		for e := range t.Events() {
			if e&tun.EventUp != 0 && !canup.Load() {
				continue
			}
			select {
			case ch <- e:
			default:
			}
		}
		close(ch)
	}()
	return &blockup{Device: t, ch: ch, canup: canup}
}

func (b *blockup) Events() <-chan tun.Event {
	return b.ch
}
