package turn

import (
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

type conn struct {
	a    *allocation
	peer *peer
	q    chan []byte

	mu    sync.Mutex
	peers map[*peer]struct{}
	rdead time.Time
	wdead time.Time

	once   sync.Once
	closed atomic.Bool
	done   chan struct{}
}

func (a *allocation) newConn(addr *net.UDPAddr) *conn {
	p := a.peerFor(addr)
	c := &conn{
		a:     a,
		peer:  p,
		q:     make(chan []byte, 256),
		done:  make(chan struct{}),
		peers: map[*peer]struct{}{p: {}},
	}
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.lastUsed = time.Now()
	p.mu.Unlock()
	return c
}

func (c *conn) push(payload []byte) {
	if c.closed.Load() {
		return
	}
	b := make([]byte, len(payload))
	copy(b, payload)
	select {
	case c.q <- b:
	default:
	}
}

func (c *conn) attach(p *peer) {
	c.mu.Lock()
	if _, ok := c.peers[p]; ok {
		c.mu.Unlock()
		return
	}
	c.peers[p] = struct{}{}
	c.mu.Unlock()
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

func (c *conn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.closed.Load() {
		return 0, nil, errClosed
	}
	c.mu.Lock()
	deadline := c.rdead
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return 0, nil, readTimeout()
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case b := <-c.q:
		n := copy(p, b)
		if n < len(b) {
			return 0, nil, errShortPacket
		}
		return n, c.peer.addr, nil
	case <-timeout:
		return 0, nil, readTimeout()
	case <-c.done:
		return 0, nil, errClosed
	case <-c.a.done:
		return 0, nil, errClosed
	}
}

func (c *conn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, errClosed
	}
	target := c.peer
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil && ua.IP != nil && !ua.IP.IsUnspecified() {
		if ua.Port != target.addr.Port || !ua.IP.Equal(target.addr.IP) {
			target = c.a.peerFor(ua)
			c.attach(target)
		}
	}
	return c.a.send(target, p)
}

func (c *conn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		close(c.done)
		c.mu.Lock()
		for p := range c.peers {
			p.mu.Lock()
			delete(p.conns, c)
			p.mu.Unlock()
		}
		c.mu.Unlock()
		c.a.release()
	})
	return nil
}

func (c *conn) LocalAddr() net.Addr {
	if c.a.relayed != nil {
		return c.a.relayed
	}
	return c.peer.addr
}

func (c *conn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdead = t
	c.wdead = t
	c.mu.Unlock()
	return nil
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdead = t
	c.mu.Unlock()
	return nil
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wdead = t
	c.mu.Unlock()
	return nil
}

func readTimeout() error {
	return &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
}

var _ xnet.PacketConn = (*conn)(nil)
