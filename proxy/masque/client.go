package masque

import (
	"context"
	go_errors "errors"
	"io"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/masque"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

const (
	establishTimeout = 10 * time.Second
	retryInterval    = time.Second
)

type Client struct {
	server        *protocol.ServerSpec
	policyManager policy.Manager
	remoteDNS     []netip.Addr

	ctx    context.Context
	cancel context.CancelFunc

	opening   chan struct{}
	xmux      *splithttp.XmuxManager
	dialCtx   context.Context
	dialer    internet.Dialer
	lastErr   error
	lastErrAt time.Time

	tunnelsMu sync.Mutex
	tunnels   map[*tunnel]struct{}
}

func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	v := core.MustFromContext(ctx)
	p := v.GetFeature(policy.ManagerType()).(policy.Manager)

	streamSettings := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig)
	transportConfig, ok := streamSettings.ProtocolSettings.(*masque.Config)
	if !ok {
		return nil, errors.New("not masque transport")
	}
	if tls.ConfigFromStreamSettings(streamSettings) == nil {
		return nil, errors.New(`MASQUE requires "security": "tls"`)
	}
	if config.Server == nil {
		return nil, errors.New(`no target server found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	dns := config.RemoteDns
	if len(dns) == 0 {
		dns = []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"}
	}
	remoteDNS := make([]netip.Addr, 0, len(dns))
	for _, s := range dns {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, errors.New("invalid remote DNS server ", s).Base(err)
		}
		remoteDNS = append(remoteDNS, addr)
	}

	c := &Client{
		server:        server,
		policyManager: p,
		remoteDNS:     remoteDNS,
		opening:       make(chan struct{}, 1),
		tunnels:       make(map[*tunnel]struct{}),
	}
	xmuxConfig := transportConfig.Xmux
	if xmuxConfig == nil {
		xmuxConfig = &splithttp.XmuxConfig{}
	}
	c.xmux = splithttp.NewXmuxManager(*xmuxConfig, c.newXmuxConn)
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c, nil
}

// DialNative opens the application socket directly in the authenticated CONNECT-IP tunnel.
func (c *Client) DialNative(ctx context.Context, dialer internet.Dialer) (net.Conn, error) {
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
	ob.Name = "masque"
	ob.CanSpliceCopy = 3

	type result struct {
		conn net.Conn
		err  error
	}
	ready := make(chan result)
	// The pool can finish opening its tunnel after the acquiring caller leaves.
	go func() {
		conn, err := c.openNative(ctx, dialer, ob.Target)
		select {
		case ready <- result{conn, err}:
		case <-ctx.Done():
			common.Close(conn)
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ready:
		if err := ctx.Err(); err != nil {
			common.Close(r.conn)
			return nil, err
		}
		return r.conn, r.err
	}
}

func (c *Client) openNative(ctx context.Context, dialer internet.Dialer, target net.Destination) (net.Conn, error) {
	lease, tunnel, err := c.getTunnel(ctx, dialer)
	if err != nil {
		return nil, errors.New("failed to establish CONNECT-IP tunnel").Base(err)
	}
	timeouts := c.policyManager.ForLevel(0).Timeouts
	conn, err := tunnel.dialDestination(ctx, target, timeouts.Handshake)
	if err != nil {
		lease.DoneRunning()
		return nil, err
	}
	return proxy.WithOutboundPolicy(&leasedConn{Conn: conn, lease: lease}, timeouts), nil
}

type leasedConn struct {
	net.Conn
	lease *splithttp.XmuxClient
}

func (c *leasedConn) Close() error {
	defer c.lease.DoneRunning()
	return c.Conn.Close()
}

func (t *tunnel) dialDestination(ctx context.Context, target net.Destination, timeout time.Duration) (net.Conn, error) {
	if target.Network == net.Network_TCP && timeout != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	conn, err := t.tnet.DialContext(ctx, target.Network.SystemString(), target.NetAddr())
	if err != nil {
		return nil, errors.New("failed to create ", target.Network, " connection").Base(err)
	}
	return conn, nil
}

func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	ob.Name = "masque"
	ob.CanSpliceCopy = 3

	xmuxClient, t, err := c.getTunnel(ctx, dialer)
	if err != nil {
		return errors.New("failed to establish CONNECT-IP tunnel").Base(err)
	}
	defer xmuxClient.DoneRunning()

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}

	sessionPolicy := c.policyManager.ForLevel(0)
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

	var reader buf.Reader
	var writer buf.Writer

	switch ob.Target.Network {
	case net.Network_TCP:
		dialCtx := ctx
		if sessionPolicy.Timeouts.Handshake == 0 {
			dialCtx = context.Background()
		}
		conn, err := t.dialDestination(dialCtx, ob.Target, sessionPolicy.Timeouts.Handshake)
		if err != nil {
			return err
		}
		defer conn.Close()
		reader = buf.NewReader(conn)
		writer = buf.NewWriter(conn)
	case net.Network_UDP:
		conn, err := t.dialDestination(context.Background(), ob.Target, 0)
		if err != nil {
			return err
		}
		defer conn.Close()
		uc := &wireguard.UDPConnClient{
			PacketConn: conn.(*net.PacketConnWrapper).PacketConn,
			Dest:       conn.RemoteAddr().(*net.UDPAddr),
		}
		reader = uc
		writer = uc
	default:
		panic(ob.Target.Network)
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

func (c *Client) getTunnel(ctx context.Context, dialer internet.Dialer) (*splithttp.XmuxClient, *tunnel, error) {
	select {
	case c.opening <- struct{}{}:
		defer func() { <-c.opening }()
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, nil, errors.New("closed")
	}
	if c.ctx.Err() != nil {
		return nil, nil, errors.New("closed")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var xmuxClient *splithttp.XmuxClient
	if c.lastErr != nil && time.Since(c.lastErrAt) < retryInterval {
		if xmuxClient = c.xmux.GetExistingXmuxClient(ctx); xmuxClient == nil {
			return nil, nil, c.lastErr
		}
	} else {
		c.dialCtx, c.dialer = ctx, dialer
		xmuxClient = c.xmux.GetXmuxClient(ctx)
		c.dialCtx, c.dialer = nil, nil
		if err := xmuxClient.XmuxConn.(*tunnel).err; err != nil {
			if xmuxClient = c.xmux.GetExistingXmuxClient(ctx); xmuxClient == nil {
				return nil, nil, err
			}
		}
	}
	t := xmuxClient.XmuxConn.(*tunnel)
	if c.ctx.Err() != nil {
		return nil, nil, errors.New("closed")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	xmuxClient.AddRunning()
	return xmuxClient, t, nil
}

func (c *Client) newXmuxConn() splithttp.XmuxConn {
	t, err := c.establish(c.dialCtx, c.dialer)
	if err != nil {
		c.lastErr, c.lastErrAt = err, time.Now()
		return failedTunnel(err)
	}
	c.lastErr = nil
	c.tunnelsMu.Lock()
	if c.tunnels == nil {
		c.tunnelsMu.Unlock()
		t.close()
		return failedTunnel(errors.New("closed"))
	}
	c.tunnels[t] = struct{}{}
	c.tunnelsMu.Unlock()
	if t.IsClosed() {
		c.removeTunnel(t)
	}
	return t
}

func (c *Client) removeTunnel(t *tunnel) {
	c.tunnelsMu.Lock()
	delete(c.tunnels, t)
	c.tunnelsMu.Unlock()
}

func (c *Client) establish(ctx context.Context, dialer internet.Dialer) (*tunnel, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), establishTimeout)
	defer cancel()
	defer context.AfterFunc(c.ctx, cancel)()
	conn, err := dialer.Dial(ctx, c.server.Destination)
	if err != nil {
		return nil, err
	}
	mconn, ok := stat.TryUnwrapStatsConn(conn).(*masque.Conn)
	if !ok {
		conn.Close()
		return nil, errors.New("not a CONNECT-IP connection")
	}
	t, err := newTunnel(conn, mconn.LocalAddrs(), c.remoteDNS, c.removeTunnel)
	if err != nil {
		conn.Close()
		return nil, err
	}
	errors.LogInfo(ctx, "MASQUE: tunnel established from ", mconn.LocalAddrs())
	return t, nil
}

func (c *Client) Close() error {
	c.cancel()
	c.tunnelsMu.Lock()
	tunnels := c.tunnels
	c.tunnels = nil
	c.tunnelsMu.Unlock()
	for t := range tunnels {
		t.close()
	}
	return nil
}

type tunnel struct {
	conn      stat.Connection
	dev       tun.Device
	tnet      *wireguard.Net
	done      chan struct{}
	closeOnce sync.Once
	onClose   func(*tunnel)
	err       error
}

func failedTunnel(err error) *tunnel {
	t := &tunnel{err: err, done: make(chan struct{})}
	t.close()
	return t
}

func (t *tunnel) IsClosed() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

func (t *tunnel) Close() error {
	t.close()
	return nil
}

func newTunnel(conn stat.Connection, local []netip.Addr, remoteDNS []netip.Addr, onClose func(*tunnel)) (*tunnel, error) {
	var dns []netip.Addr
	for _, addr := range remoteDNS {
		if slices.ContainsFunc(local, func(l netip.Addr) bool { return l.Is4() == addr.Is4() }) {
			dns = append(dns, addr)
		}
	}
	if len(dns) == 0 {
		errors.LogWarning(context.Background(), "MASQUE: no remote DNS server is reachable from the assigned addresses ", local, ", domain names will fail to resolve")
		dns = remoteDNS
	}

	dev, tnet, err := wireguard.CreateNetTUN(local, dns, masque.MinPacketSize, nil)
	if err != nil {
		return nil, err
	}
	t := &tunnel{
		conn:    conn,
		dev:     dev,
		tnet:    tnet,
		done:    make(chan struct{}),
		onClose: onClose,
	}
	go t.readFromTunnel()
	go t.writeToTunnel()
	return t, nil
}

func (t *tunnel) readFromTunnel() {
	defer t.close()
	b := make([]byte, buf.Size)
	for {
		n, err := t.conn.Read(b)
		if err != nil {
			if go_errors.Is(err, io.ErrShortBuffer) {
				continue
			}
			errors.LogInfoInner(context.Background(), err, "MASQUE: tunnel closed")
			return
		}
		t.dev.Write([][]byte{b[:n]}, 0)
	}
}

func (t *tunnel) writeToTunnel() {
	bufs := [][]byte{make([]byte, masque.MinPacketSize)}
	sizes := []int{0}
	for {
		if _, err := t.dev.Read(bufs, sizes, 0); err != nil {
			return
		}
		if _, err := t.conn.Write(bufs[0][:sizes[0]]); err != nil {
			var ptb *masque.PacketTooBigError
			if go_errors.As(err, &ptb) {
				go t.dev.Write([][]byte{ptb.ICMP}, 0)
			}
		}
	}
}

func (t *tunnel) close() {
	t.closeOnce.Do(func() {
		close(t.done)
		if t.conn != nil {
			t.conn.Close()
		}
		if t.dev != nil {
			t.dev.Close()
		}
		if t.onClose != nil {
			t.onClose(t)
		}
	})
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
