package xdns

import (
	"context"
	"io"
	"sync"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type TCPResolver struct {
	ctx    context.Context
	cancel context.CancelFunc
	dest   net.Destination
	dialer *internet.MaskDialer

	udpAddr *net.UDPAddr
	readCh  chan []byte
	sendCh  chan []byte
	wg      sync.WaitGroup
	mu      sync.Mutex
}

func NewTCPResolver(ctx context.Context, config *ResolverProto, dialer *internet.MaskDialer) (Resolver, error) {
	dest, err := net.ParseDestination("tcp:" + config.Addr)
	if err != nil {
		return nil, err
	}
	connCtx, cancel := xctx.ContextWithParents(context.WithoutCancel(ctx), dialer.Owner())
	r := &TCPResolver{
		ctx:    connCtx,
		cancel: cancel,
		dest:   dest,
		dialer: dialer,
		readCh: make(chan []byte),
		sendCh: make(chan []byte),
	}
	go r.run(config.Worker)
	return r, nil
}

func (r *TCPResolver) setaddr(addr net.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch v := addr.(type) {
	case *net.TCPAddr:
		r.udpAddr = &net.UDPAddr{IP: v.IP, Port: v.Port}
	case *net.UDPAddr:
		r.udpAddr = v
	default:
		panic(v)
	}
}

func (r *TCPResolver) read(reader io.Reader, p []byte) (l int, err error) {
	if _, err := io.ReadFull(reader, p[:2]); err != nil {
		return 0, err
	}
	l = int(p[0])<<8 | int(p[1])
	if l == 0 || l > 4096 {
		return 0, errors.New("err resp len ", l)
	}
	if _, err = io.ReadFull(reader, p[:l]); err != nil {
		return 0, err
	}
	return l, nil
}

// tcpResolverConn pairs a worker TCP connection with its r.ctx AfterFunc cancel hook
// so Close() immediately unblocks pending Read/Write calls without double-closing.
type tcpResolverConn struct {
	net.Conn
	stop func() bool
}

func (c *tcpResolverConn) close() {
	if c.Conn == nil {
		return
	}
	conn := c.Conn
	c.Conn = nil
	stop := c.stop
	c.stop = nil
	if stop == nil || stop() {
		_ = conn.Close()
	}
}

func (r *TCPResolver) do(conn *tcpResolverConn, buf *[4096 + 2]byte, p []byte) error {
	if conn.Conn == nil {
		c, err := r.dialer.DialTCP(r.ctx, r.dest)
		if err != nil {
			return err
		}
		conn.Conn = c
		conn.stop = context.AfterFunc(r.ctx, func() { _ = c.Close() })
		r.setaddr(c.RemoteAddr())
	}

	l := len(p)
	buf[0] = byte(l >> 8)
	buf[1] = byte(l)
	copy(buf[2:], p)
	if _, err := conn.Write(buf[:2+len(p)]); err != nil {
		conn.close()
		return err
	}

	b := pool4K.Get().([]byte)
	l, err := r.read(conn, b)
	if err != nil {
		conn.close()
		pool4K.Put(b[:cap(b)])
		return err
	}
	select {
	case <-r.ctx.Done():
		pool4K.Put(b[:cap(b)])
	case r.readCh <- b[:l]:
	}
	return nil
}

func (r *TCPResolver) worker() {
	defer r.wg.Done()

	var conn tcpResolverConn
	defer conn.close()
	var buf [4096 + 2]byte
	for r.ctx.Err() == nil {
		var p []byte
		select {
		case <-r.ctx.Done():
			return
		case p = <-r.sendCh:
		}
		if err := r.do(&conn, &buf, p); err != nil {
			errors.LogErrorInner(context.Background(), err, "do err")
		}
	}
}

func (r *TCPResolver) run(worker int32) {
	for range worker {
		r.wg.Add(1)
		go r.worker()
	}
	r.wg.Wait()
	close(r.readCh)
}

func (r *TCPResolver) Addr() *net.UDPAddr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.udpAddr
}

func (r *TCPResolver) Read(p []byte) (n int, err error) {
	packet, ok := <-r.readCh
	if ok {
		n = copy(p, packet)
		pool4K.Put(packet[:cap(packet)])
		return n, nil
	}
	return 0, io.ErrClosedPipe
}

func (r *TCPResolver) Send(p []byte) {
	select {
	case <-r.ctx.Done():
	case r.sendCh <- append([]byte(nil), p...):
	}
}

func (r *TCPResolver) Close() {
	r.cancel()
}
