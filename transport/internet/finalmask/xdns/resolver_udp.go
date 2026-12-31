package xdns

import (
	"context"
	"io"
	"sync"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type UDPResolver struct {
	ctx    context.Context
	cancel context.CancelFunc
	dest   net.Destination
	dialer *internet.MaskDialer

	conn    net.PacketConn
	udpAddr *net.UDPAddr

	readCh    chan []byte
	closeOnce sync.Once
	wg        sync.WaitGroup
	mu        sync.Mutex
}

func NewUDPResolver(ctx context.Context, config *ResolverProto, dialer *internet.MaskDialer) (Resolver, error) {
	dest, err := net.ParseDestination("udp:" + config.Addr)
	if err != nil {
		return nil, err
	}
	connCtx, cancel := xctx.ContextWithParents(context.WithoutCancel(ctx), dialer.Owner())
	r := &UDPResolver{
		ctx:    connCtx,
		cancel: cancel,
		dest:   dest,
		dialer: dialer,
		readCh: make(chan []byte),
	}
	if err := r.dial(ctx); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

func (r *UDPResolver) dial(ctx context.Context) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	if r.conn != nil {
		return nil
	}
	conn, remoteAddr, err := r.dialer.DialUDP(ctx, r.dest)
	if err != nil {
		return err
	}
	if err := r.ctx.Err(); err != nil {
		_ = conn.Close()
		return err
	}
	r.conn = conn
	r.udpAddr = remoteAddr.(*net.UDPAddr)
	r.wg.Add(1)
	go r.recv(conn)
	return nil
}

func (r *UDPResolver) recv(conn net.PacketConn) {
	defer r.wg.Done()

	var buf [4096]byte
	for {
		n, _, err := conn.ReadFrom(buf[:])
		if err != nil {
			break
		}
		p := pool4K.Get().([]byte)
		copy(p, buf[:n])
		select {
		case <-r.ctx.Done():
			pool4K.Put(p[:cap(p)])
			return
		case r.readCh <- p[:n]:
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.conn != nil {
		_ = conn.Close()
		r.conn = nil
	}
}

func (r *UDPResolver) Addr() *net.UDPAddr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.udpAddr
}

func (r *UDPResolver) Read(p []byte) (n int, err error) {
	packet, ok := <-r.readCh
	if ok {
		n = copy(p, packet)
		pool4K.Put(packet[:cap(packet)])
		return n, nil
	}
	return 0, io.ErrClosedPipe
}

func (r *UDPResolver) Send(p []byte) {
	r.mu.Lock()
	if err := r.dial(r.ctx); err != nil {
		r.mu.Unlock()
		return
	}
	conn, addr := r.conn, r.udpAddr
	r.mu.Unlock()
	_, _ = conn.WriteTo(p, addr)
}

func (r *UDPResolver) Close() {
	r.closeOnce.Do(func() {
		r.cancel()
		r.mu.Lock()
		conn := r.conn
		r.conn = nil
		r.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		r.wg.Wait()
		close(r.readCh)
	})
}
