package inbound

import (
	"context"
	"errors"
	stdnet "net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy"
	testtcp "github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"google.golang.org/protobuf/proto"
)

type lifecycleInbound struct {
	readingInbound
	ctx         context.Context
	startErr    error
	closeCtxErr error
	closeCalls  int
}

func (p *lifecycleInbound) Start() error { return p.startErr }

func (p *lifecycleInbound) Close() error {
	p.closeCtxErr = p.ctx.Err()
	p.closeCalls++
	return nil
}

func newLifecycleHandler(t *testing.T, ctx context.Context, tag string, port net.Port, p *lifecycleInbound) *AlwaysOnInboundHandler {
	t.Helper()
	handler, err := NewAlwaysOnInboundHandler(ctx, tag, &proxyman.ReceiverConfig{
		Listen:   net.NewIPOrDomain(net.LocalHostIP),
		PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}},
	}, nil, &policy.Instance{}, nil, nil, func(ctx context.Context, _ *serial.TypedMessage, _ *AlwaysOnInboundHandler) (proxy.Inbound, proto.Message, error) {
		p.ctx = ctx
		return p, nil, nil
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, handler.Close()) })
	return handler
}

func useTCPTransport(t *testing.T) {
	t.Helper()
	transports := internet.Transports
	internet.Transports = map[string]internet.Transport{
		"tcp": {NewConfig: func() interface{} { return new(tcp.Config) }, Listen: tcp.ListenTCP},
	}
	t.Cleanup(func() { internet.Transports = transports })
}

func TestInboundHandlerContext(t *testing.T) {
	useTCPTransport(t)

	instanceCtx, cancelInstance := context.WithCancel(context.WithValue(context.Background(), connectionContextKey{}, "instance"))
	defer cancelInstance()
	manager, err := New(instanceCtx, nil)
	require.NoError(t, err)
	require.NoError(t, manager.Start())
	t.Cleanup(func() { require.NoError(t, manager.Close()) })

	startInbound := func(tag string) (*lifecycleInbound, context.Context, stdnet.Conn) {
		p := &lifecycleInbound{readingInbound: readingInbound{
			started: make(chan context.Context, 1),
			result:  make(chan error, 1),
		}}
		handler := newLifecycleHandler(t, instanceCtx, tag, testtcp.PickPort(), p)
		require.NoError(t, manager.AddHandler(instanceCtx, handler))
		require.NotSame(t, instanceCtx, p.ctx)
		require.Same(t, p.ctx, handler.workers[0].ctx)
		require.Equal(t, "instance", p.ctx.Value(connectionContextKey{}))
		client, err := stdnet.DialTimeout("tcp", handler.workers[0].listener.Addr().String(), 2*time.Second)
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close() })
		select {
		case connCtx := <-p.started:
			require.Equal(t, "instance", connCtx.Value(connectionContextKey{}))
			return p, connCtx, client
		case <-time.After(2 * time.Second):
			t.Fatal("proxy.Process did not start")
			return nil, nil, nil
		}
	}

	first, firstConnCtx, _ := startInbound("first")
	second, secondConnCtx, secondClient := startInbound("second")

	require.NoError(t, manager.RemoveHandler(instanceCtx, "first"))
	require.ErrorIs(t, first.closeCtxErr, context.Canceled)
	require.ErrorIs(t, firstConnCtx.Err(), context.Canceled)
	require.NoError(t, instanceCtx.Err())
	require.NoError(t, second.ctx.Err())
	require.NoError(t, secondConnCtx.Err())
	select {
	case err := <-first.result:
		require.ErrorIs(t, err, stdnet.ErrClosed)
	case <-time.After(2 * time.Second):
		t.Fatal("removing the inbound did not unblock its connection")
	}

	require.NoError(t, secondClient.SetWriteDeadline(time.Now().Add(2*time.Second)))
	_, err = secondClient.Write([]byte{1})
	require.NoError(t, err)
	select {
	case err := <-second.result:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("the second inbound stopped receiving traffic")
	}

	cancelInstance()
	require.ErrorIs(t, second.ctx.Err(), context.Canceled)
	require.NoError(t, manager.Close())
	require.ErrorIs(t, second.closeCtxErr, context.Canceled)
}

func TestInboundHandlerContextOnFailure(t *testing.T) {
	useTCPTransport(t)
	ctx := context.Background()
	failure := errors.New("failed")

	t.Run("construct", func(t *testing.T) {
		var proxyCtx context.Context
		_, err := NewAlwaysOnInboundHandler(ctx, "test", &proxyman.ReceiverConfig{}, nil, nil, nil, nil, func(ctx context.Context, _ *serial.TypedMessage, _ *AlwaysOnInboundHandler) (proxy.Inbound, proto.Message, error) {
			proxyCtx = ctx
			return nil, nil, failure
		})
		require.ErrorIs(t, err, failure)
		require.ErrorIs(t, proxyCtx.Err(), context.Canceled)
	})

	t.Run("start", func(t *testing.T) {
		manager, err := New(ctx, nil)
		require.NoError(t, err)
		require.NoError(t, manager.Start())
		t.Cleanup(func() { require.NoError(t, manager.Close()) })
		p := &lifecycleInbound{startErr: failure}
		handler := newLifecycleHandler(t, ctx, "test", 0, p)
		require.ErrorContains(t, manager.AddHandler(ctx, handler), failure.Error())
		require.Empty(t, manager.ListHandlers(ctx))
		require.ErrorIs(t, p.closeCtxErr, context.Canceled)
		require.Equal(t, 1, p.closeCalls)
	})

	t.Run("duplicate tag", func(t *testing.T) {
		manager, err := New(ctx, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, manager.Close()) })
		original, rejected := &lifecycleInbound{}, &lifecycleInbound{}
		handler := newLifecycleHandler(t, ctx, "test", 0, original)
		require.NoError(t, manager.AddHandler(ctx, handler))
		require.ErrorContains(t, manager.AddHandler(ctx, handler), "existing tag")
		require.ErrorContains(t, manager.AddHandler(ctx, newLifecycleHandler(t, ctx, "test", 0, rejected)), "existing tag")
		require.ErrorIs(t, rejected.closeCtxErr, context.Canceled)
		require.Equal(t, 1, rejected.closeCalls)
		require.NoError(t, original.ctx.Err())
		require.Zero(t, original.closeCalls)
		require.Equal(t, []*AlwaysOnInboundHandler{handler}, manager.ListHandlers(ctx))
	})
}
