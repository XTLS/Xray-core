package masque

import (
	"context"
	go_errors "errors"
	"io"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet/masque"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	establishTimeout = 10 * time.Second
	retryInterval    = time.Second
)

type Client struct {
	parent        *proxyman.Handler
	destination   net.Destination
	user          *protocol.MemoryUser
	policyManager *policy.Instance
	remoteDNS     []netip.Addr

	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	xmux      *splithttp.XmuxManager
	dialCtx   context.Context
	lastErr   error
	lastErrAt time.Time

	tunnelsMu sync.Mutex
	tunnels   map[*tunnel]struct{}
}

func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)
	streamSettings := parent.StreamSettings
	if streamSettings == nil {
		return nil, errors.New("not masque transport")
	}
	transportConfig, ok := streamSettings.ProtocolSettings.(*masque.Config)
	if !ok {
		return nil, errors.New("not masque transport")
	}
	if tls.ConfigFromStreamSettings(streamSettings) == nil {
		return nil, errors.New(`MASQUE requires "security": "tls"`)
	}
	dest, err := protocol.NewServerDestination(config.Address, config.Port)
	if err != nil {
		return nil, errors.New("failed to get server destination").Base(err)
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
		parent:        parent,
		destination:   dest,
		user:          config.User.ToOutboundMemoryUser(),
		policyManager: instance.Policy,
		remoteDNS:     remoteDNS,
		tunnels:       make(map[*tunnel]struct{}),
	}
	xmuxConfig := transportConfig.Xmux
	if xmuxConfig == nil {
		xmuxConfig = &splithttp.XmuxConfig{}
	}
	c.xmux = splithttp.NewXmuxManager(*xmuxConfig, c.newXmuxConn)
	c.ctx, c.cancel = context.WithCancel(ctx)
	return c, nil
}

func (c *Client) Name() string {
	return "masque"
}

func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	ob := session.OutboundFromContext(ctx)
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}

	xmuxClient, t, err := c.getTunnel(ctx)
	if err != nil {
		return errors.New("failed to establish CONNECT-IP tunnel").Base(err)
	}
	defer xmuxClient.DoneRunning()

	sessionPolicy := c.policyManager.ForLevel(0)
	if c.user != nil {
		sessionPolicy = c.policyManager.ForLevel(c.user.Level)
	}
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	var reader buf.Reader
	var writer buf.Writer

	switch ob.Target.Network {
	case net.Network_TCP:
		var conn net.Conn
		var err error
		if sessionPolicy.Timeouts.Handshake != 0 {
			timeoutCtx, timeoutCancel := context.WithTimeout(ctx, sessionPolicy.Timeouts.Handshake)
			conn, err = t.tnet.DialContext(timeoutCtx, "tcp", ob.Target.NetAddr())
			timeoutCancel()
		} else {
			conn, err = t.tnet.Dial("tcp", ob.Target.NetAddr())
		}
		if err != nil {
			return errors.New("failed to create TCP connection").Base(err)
		}
		defer conn.Close()
		reader = buf.NewReader(conn)
		writer = buf.NewWriter(conn)
	case net.Network_UDP:
		conn, err := t.tnet.Dial("udp", ob.Target.NetAddr())
		if err != nil {
			return errors.New("failed to create UDP connection").Base(err)
		}
		defer conn.Close()
		uc := &wireguard.UDPConnClient{
			PacketConn: conn.(*net.PacketConnWrapper).PacketConn,
			Dest:       conn.RemoteAddr().(*net.UDPAddr),
			DialAddr:   ob.Target.Address,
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

func (c *Client) getTunnel(ctx context.Context) (*splithttp.XmuxClient, *tunnel, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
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
		c.dialCtx = ctx
		xmuxClient = c.xmux.GetXmuxClient(ctx)
		c.dialCtx = nil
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
	xmuxClient.AddRunning()
	return xmuxClient, t, nil
}

func (c *Client) newXmuxConn() splithttp.XmuxConn {
	t, err := c.establish(c.dialCtx)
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

func (c *Client) establish(ctx context.Context) (*tunnel, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), establishTimeout)
	defer cancel()
	defer context.AfterFunc(c.ctx, cancel)()
	var conn stat.Connection
	var dialErr error
	if err := retry.ExponentialBackoff(5, 100).On(func() error {
		if err := ctx.Err(); err != nil {
			dialErr = err
			return nil
		}
		if err := c.ctx.Err(); err != nil {
			dialErr = err
			return nil
		}
		var err error
		conn, err = c.parent.Transport.Dial(ctx, c.destination)
		if err != nil {
			conn = nil
			if ctx.Err() != nil || c.ctx.Err() != nil {
				dialErr = err
				return nil
			}
			return err
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if dialErr != nil {
		return nil, dialErr
	}
	conn = c.parent.WrapStatConn(conn)
	mconn, ok := stat.TryUnwrapStatsConn(conn).(*masque.Conn)
	if !ok {
		conn.Close()
		return nil, errors.New("not a CONNECT-IP connection")
	}
	t, err := newTunnel(c.ctx, conn, mconn.LocalAddrs(), c.remoteDNS, c.removeTunnel)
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

func newTunnel(ctx context.Context, conn stat.Connection, local []netip.Addr, remoteDNS []netip.Addr, onClose func(*tunnel)) (*tunnel, error) {
	var dns []netip.Addr
	for _, addr := range remoteDNS {
		if slices.ContainsFunc(local, func(l netip.Addr) bool { return l.Is4() == addr.Is4() }) {
			dns = append(dns, addr)
		}
	}
	if len(dns) == 0 {
		errors.LogWarning(ctx, "MASQUE: no remote DNS server is reachable from the assigned addresses ", local, ", domain names will fail to resolve")
		dns = remoteDNS
	}

	dev, tnet, err := wireguard.CreateNetTUN(ctx, local, dns, masque.MinPacketSize, nil)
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
