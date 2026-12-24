package turn

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/stun/v4"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

// Each dial owns its Pion relay. Read datagrams directly from it so sessions
// talking to the same peer never share replies.
type conn struct {
	net.PacketConn
	ctrl   *control
	peer   *net.UDPAddr
	closed atomic.Bool

	// Pion manages permissions unless noChannelBind is set.
	permissions *sync.Map // netip.Addr -> *permission
}

func (c *Config) dialUDP(ctx context.Context, fm *internet.FinalMask, s endpoint, server *Server, peer *net.UDPAddr) (*conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.dialTimeout())
	defer cancel()
	ctrl, err := c.openControl(ctx, fm, s, server, relayFamily(peer.IP))
	if err != nil {
		return nil, err
	}
	abort := context.AfterFunc(ctx, ctrl.shutdown)
	relay, err := ctrl.client.AllocateWithContext(ctx)
	if !abort() || err != nil {
		ctrl.shutdown()
		if relay != nil {
			_ = relay.Close()
		}
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}

	conn := &conn{PacketConn: relay, ctrl: ctrl, peer: peer}
	if c.DisableChannelBind {
		conn.permissions = new(sync.Map)
		go conn.refreshPermissions()
	}
	go ctrl.watch(fm.OwnerCtx, conn)
	return conn, nil
}

func (c *conn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.ctrl.close(c.PacketConn)
	}
	return nil
}

func (c *conn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	if len(b) > maxPacketSize {
		return 0, errors.New("turn: packet too large")
	}
	target, _ := addr.(*net.UDPAddr)
	if target == nil || len(target.IP) == 0 || target.IP.IsUnspecified() {
		target = c.peer
	}
	if c.permissions == nil {
		return c.PacketConn.WriteTo(b, target)
	}
	return c.sendIndication(b, target)
}

type permission struct {
	mu        sync.Mutex
	addr      *net.UDPAddr
	refreshAt time.Time
}

// Pion WriteTo automatically binds a channel. For noChannelBind use its
// permission API and send the datagram as a Send indication instead.
func (c *conn) sendIndication(b []byte, target *net.UDPAddr) (int, error) {
	ip := target.AddrPort().Addr().Unmap()
	p, ok := c.permissions.Load(ip)
	if !ok {
		p, _ = c.permissions.LoadOrStore(ip, &permission{addr: net.UDPAddrFromAddrPort(target.AddrPort())})
	}
	if err := c.ensurePermission(p.(*permission)); err != nil {
		return 0, err
	}
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	m, err := stun.Build(stun.TransactionID, stun.NewType(stun.MethodSend, stun.ClassIndication))
	if err != nil {
		return 0, err
	}
	peer := stun.XORMappedAddress{IP: target.IP, Port: target.Port}
	if err := peer.AddToAs(m, stun.AttrXORPeerAddress); err != nil {
		return 0, err
	}
	m.Add(stun.AttrData, b)
	if _, err := c.ctrl.client.WriteTo(m.Raw, c.ctrl.client.TURNServerAddr()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *conn) ensurePermission(p *permission) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Now().Before(p.refreshAt) {
		return nil
	}
	if err := c.ctrl.client.CreatePermission(p.addr); err != nil {
		// Pion updates its nonce on 438. Retry with the new nonce.
		if retry := c.ctrl.client.CreatePermission(p.addr); retry != nil {
			return retry
		}
	}
	p.refreshAt = time.Now().Add(3 * time.Minute)
	return nil
}

func (c *conn) refreshPermissions() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-c.ctrl.serverDone:
			return
		case <-t.C:
			c.permissions.Range(func(_, value any) bool {
				_ = c.ensurePermission(value.(*permission))
				return !c.closed.Load()
			})
		}
	}
}
