package inbound

import (
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	testtcp "github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tcp"
)

type readingInbound struct {
	started chan context.Context
	result  chan error
}

func (*readingInbound) Network() []net.Network {
	return []net.Network{net.Network_TCP, net.Network_UNIX}
}

func (p *readingInbound) Process(ctx context.Context, _ net.Network, conn stat.Connection, _ routing.Dispatcher) error {
	p.started <- ctx
	var b [1]byte
	_, err := conn.Read(b[:])
	p.result <- err
	return err
}

type connectionContextKey struct{}

type pipeConnection struct {
	net.Conn
	reading chan struct{}
}

func (c pipeConnection) Read(b []byte) (int, error) {
	close(c.reading)
	return c.Conn.Read(b)
}

func (pipeConnection) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 12345}
}

func (pipeConnection) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 54321}
}

func TestStreamWorkerConnectionContext(t *testing.T) {
	for _, name := range []string{"TCP", "Unix"} {
		t.Run(name, func(t *testing.T) {
			p := &readingInbound{started: make(chan context.Context, 1), result: make(chan error, 1)}
			workerCtx := context.WithValue(context.Background(), connectionContextKey{}, "worker")
			connCtx, cancel := context.WithCancel(context.WithValue(workerCtx, connectionContextKey{}, "connection"))
			defer cancel()

			var callback func(context.Context, stat.Connection)
			if name == "TCP" {
				w := &tcpWorker{ctx: workerCtx, address: net.LocalHostIP, proxy: p}
				callback = w.callback
			} else {
				w := &dsWorker{ctx: workerCtx, address: net.DomainAddress("test.sock"), proxy: p}
				callback = w.callback
			}
			conn, peer := stdnet.Pipe()
			reading := make(chan struct{})
			defer peer.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				callback(connCtx, pipeConnection{Conn: conn, reading: reading})
			}()

			select {
			case <-reading:
				ctx := <-p.started
				require.Equal(t, "connection", ctx.Value(connectionContextKey{}))
			case <-time.After(2 * time.Second):
				t.Fatal("proxy.Process did not start")
			}

			cancel()
			select {
			case <-done:
				require.ErrorIs(t, <-p.result, io.ErrClosedPipe)
			case <-time.After(2 * time.Second):
				t.Fatal("canceling the connection context did not unblock the proxy read")
			}
		})
	}
}

func TestTCPWorkerCloseCancelsAcceptedConnection(t *testing.T) {
	transports := internet.Transports
	internet.Transports = map[string]internet.Transport{
		"tcp": {NewConfig: func() interface{} { return new(tcp.Config) }, Listen: tcp.ListenTCP},
	}
	t.Cleanup(func() { internet.Transports = transports })

	p := &readingInbound{started: make(chan context.Context, 1), result: make(chan error, 1)}
	w := &tcpWorker{
		ctx:     context.WithValue(context.Background(), connectionContextKey{}, "listener"),
		address: net.LocalHostIP,
		port:    testtcp.PickPort(),
		proxy:   p,
	}
	require.NoError(t, w.Start())
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = w.Close()
		}
	})

	client, err := stdnet.DialTimeout("tcp", w.hub.Addr().String(), 2*time.Second)
	require.NoError(t, err)
	defer client.Close()

	select {
	case ctx := <-p.started:
		require.Equal(t, "listener", ctx.Value(connectionContextKey{}))
	case <-time.After(2 * time.Second):
		t.Fatal("proxy.Process did not start")
	}

	err = w.Close()
	closed = true
	require.NoError(t, err)
	select {
	case err := <-p.result:
		require.ErrorIs(t, err, stdnet.ErrClosed)
	case <-time.After(2 * time.Second):
		t.Fatal("closing the TCP worker did not unblock the proxy read")
	}
}
