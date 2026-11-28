package dispatcher

import (
	"bytes"
	"context"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

const sniffPrefixLimit = 32767

// Only the sniff prefix is retained before the application's route exists.
func (d *DefaultDispatcher) dialAfterSniffing(ctx context.Context, dest net.Destination, nested bool) net.Conn {
	ctx, cancel := context.WithCancel(ctx)
	conn := &sniffConn{
		ctx: ctx, cancel: cancel, prefix: buf.NewInbox(context.Background(), -1),
		ready: make(chan struct{}), replayed: make(chan struct{}),
		remaining: sniffPrefixLimit, network: dest.Network,
	}
	stop := context.AfterFunc(ctx, conn.prefix.Interrupt)
	go func() {
		defer close(conn.replayed)
		source := &cachedReader{reader: conn.prefix}
		defer source.Interrupt()
		dest = d.sniffDestination(ctx, dest, source)
		conn.mu.Lock()
		conn.remaining = 0
		conn.prefix.Close()
		conn.mu.Unlock()

		peer, err := d.dialRoute(ctx, dest, nested)
		// The parent dial already returned this endpoint, so it cannot report
		// a later failure of the route selected from the prefix.
		if err != nil && nested && ctx.Err() == nil {
			session.SubmitOutboundErrorToOriginator(ctx, err)
		}
		stop()
		conn.mu.Lock()
		if ctxErr := ctx.Err(); ctxErr != nil {
			common.Close(peer)
			peer, err = nil, ctxErr
		}
		conn.peer, conn.err = peer, err
		close(conn.ready)
		conn.mu.Unlock()
		if peer != nil && buf.Copy(source, &buf.SequentialWriter{Writer: peer}) != nil {
			peer.Close()
		}
	}()
	return conn
}

type sniffConn struct {
	ctx       context.Context
	cancel    context.CancelFunc
	prefix    *buf.Inbox
	ready     chan struct{}
	replayed  chan struct{}
	network   net.Network
	mu        sync.Mutex
	remaining int
	peer      net.Conn
	err       error
}

func (c *sniffConn) connection() (net.Conn, error) {
	select {
	case <-c.ready:
	case <-c.ctx.Done():
		select {
		case <-c.ready:
		default:
			return nil, c.ctx.Err()
		}
	}
	return c.peer, c.err
}

func (c *sniffConn) Read(p []byte) (int, error) {
	conn, err := c.connection()
	if err != nil {
		return 0, err
	}
	return conn.Read(p)
}

func (c *sniffConn) Write(p []byte) (int, error) {
	var err error
	c.mu.Lock()
	accepted := min(len(p), c.remaining)
	if c.network == net.Network_UDP && accepted != len(p) {
		accepted = 0
	}
	if accepted > 0 {
		err = c.prefix.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(bytes.Clone(p[:accepted]))})
		c.remaining -= accepted
	}
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if accepted == len(p) {
		return accepted, nil
	}
	conn, err := c.connection()
	if err != nil {
		return accepted, err
	}
	// Reads and Close can use the socket while the admitted prefix drains.
	<-c.replayed
	n, err := conn.Write(p[accepted:])
	return accepted + n, err
}

func (c *sniffConn) Close() error {
	c.cancel()
	c.prefix.Interrupt()
	c.mu.Lock()
	peer := c.peer
	c.mu.Unlock()
	return common.Close(peer)
}

func (c *sniffConn) LocalAddr() net.Addr  { return c.addr(net.Conn.LocalAddr) }
func (c *sniffConn) RemoteAddr() net.Addr { return c.addr(net.Conn.RemoteAddr) }

func (c *sniffConn) addr(which func(net.Conn) net.Addr) net.Addr {
	select {
	case <-c.ready:
		if c.peer != nil {
			return which(c.peer)
		}
	default:
	}
	return &net.TCPAddr{}
}

func (*sniffConn) SetDeadline(time.Time) error      { return nil }
func (*sniffConn) SetReadDeadline(time.Time) error  { return nil }
func (*sniffConn) SetWriteDeadline(time.Time) error { return nil }
