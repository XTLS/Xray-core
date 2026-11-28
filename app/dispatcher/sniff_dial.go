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
		ready: make(chan struct{}), accepting: true, network: dest.Network,
	}
	stop := context.AfterFunc(ctx, conn.prefix.Interrupt)
	go func() {
		source := &cachedReader{reader: conn.prefix}
		defer source.Interrupt()
		dest = d.sniffDestination(ctx, dest, source)
		conn.mu.Lock()
		conn.accepting = false
		conn.prefix.Close()
		conn.mu.Unlock()

		peer, err := d.dialRoute(ctx, dest, nested)
		// The parent dial already returned this endpoint, so it cannot report
		// a later failure of the route selected from the prefix.
		if err != nil && nested && ctx.Err() == nil {
			session.SubmitOutboundErrorToOriginator(ctx, err)
		}
		stop()
		conn.writeMu.Lock()
		defer conn.writeMu.Unlock()

		conn.mu.Lock()
		if ctxErr := ctx.Err(); ctxErr != nil {
			common.Close(peer)
			peer, err = nil, ctxErr
		}
		conn.peer, conn.err = peer, err
		close(conn.ready)
		conn.mu.Unlock()
		if peer != nil {
			if err := buf.Copy(source, &buf.SequentialWriter{Writer: peer}); err != nil {
				peer.Close()
			}
		}
	}()
	return conn
}

type sniffConn struct {
	ctx       context.Context
	cancel    context.CancelFunc
	prefix    *buf.Inbox
	ready     chan struct{}
	network   net.Network
	writeMu   sync.Mutex
	mu        sync.Mutex
	accepting bool
	queued    int
	peer      net.Conn
	err       error
}

func (c *sniffConn) connection() (net.Conn, error) {
	select {
	case <-c.ready:
		return c.peer, c.err
	default:
	}
	select {
	case <-c.ready:
		return c.peer, c.err
	case <-c.ctx.Done():
		return nil, c.ctx.Err()
	}
}

func (c *sniffConn) Read(p []byte) (int, error) {
	conn, err := c.connection()
	if err != nil {
		return 0, err
	}
	return conn.Read(p)
}

func (c *sniffConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	accepted := 0
	if c.accepting {
		accepted = min(len(p), sniffPrefixLimit-c.queued)
		packet := c.network == net.Network_UDP
		if packet && accepted != len(p) {
			accepted = 0
		}
		if accepted > 0 {
			err := c.prefix.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(bytes.Clone(p[:accepted]))})
			if err != nil {
				c.mu.Unlock()
				return 0, err
			}
			c.queued += accepted
		}
	}
	c.mu.Unlock()
	if accepted == len(p) {
		return accepted, nil
	}
	conn, err := c.connection()
	if err != nil {
		return accepted, err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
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

func (c *sniffConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.peer != nil {
		return c.peer.LocalAddr()
	}
	return &net.TCPAddr{}
}

func (c *sniffConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.peer != nil {
		return c.peer.RemoteAddr()
	}
	return &net.TCPAddr{}
}

func (*sniffConn) SetDeadline(time.Time) error      { return nil }
func (*sniffConn) SetReadDeadline(time.Time) error  { return nil }
func (*sniffConn) SetWriteDeadline(time.Time) error { return nil }
