package reality

import (
	"context"
	"net"
	"sync"

	goreality "github.com/xtls/reality"
)

type listener struct {
	net.Listener
	ctx    context.Context
	cancel context.CancelCauseFunc
	conns  chan net.Conn
	close  func() error
}

// NewListener runs concurrent REALITY handshakes tied to the listener's lifetime.
func NewListener(ctx context.Context, inner net.Listener, config *goreality.Config) net.Listener {
	ctx, cancel := context.WithCancelCause(ctx)
	l := &listener{
		Listener: inner,
		ctx:      ctx,
		cancel:   cancel,
		conns:    make(chan net.Conn),
		close:    sync.OnceValue(inner.Close),
	}
	context.AfterFunc(ctx, func() { _ = l.close() })
	go goreality.DetectPostHandshakeRecordsLens(config)
	go l.acceptLoop(config)
	return l
}

func (l *listener) acceptLoop(config *goreality.Config) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			l.cancel(err)
			return
		}
		go l.handshake(conn, config)
	}
}

func (l *listener) handshake(conn net.Conn, config *goreality.Config) {
	// Keep handshake panics local to the connection, as in the upstream listener.
	defer func() {
		if recover() != nil {
			_ = conn.Close()
		}
	}()
	secured, err := Server(l.ctx, conn, config)
	if err != nil {
		return
	}
	select {
	case l.conns <- secured:
	case <-l.ctx.Done():
		_ = conn.Close()
	}
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.ctx.Done():
		return nil, context.Cause(l.ctx)
	}
}

func (l *listener) Close() error {
	l.cancel(net.ErrClosed)
	return l.close()
}
