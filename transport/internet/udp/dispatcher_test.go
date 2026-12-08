package udp_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	. "github.com/xtls/xray-core/transport/internet/udp"
)

type TestDispatcher struct {
	OnDispatch func(*transport.Link) error
}

func (d *TestDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *transport.Link) error {
	return d.OnDispatch(outbound)
}

func (d *TestDispatcher) Start() error {
	return nil
}

func (d *TestDispatcher) Close() error {
	return nil
}

func (*TestDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

func TestSameDestinationDispatching(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var count uint32
	td := &TestDispatcher{
		OnDispatch: func(link *transport.Link) error {
			atomic.AddUint32(&count, 1)
			return buf.Copy(link.Reader, link.Writer)
		},
	}
	dest := net.UDPDestination(net.LocalHostIP, 53)

	var msgCount uint32
	dispatcher := NewDispatcher(td, func(ctx context.Context, packet *udp.Packet) {
		atomic.AddUint32(&msgCount, 1)
		packet.Payload.Release()
	})

	for range 6 {
		b := buf.New()
		b.WriteString("abcd")
		dispatcher.Dispatch(ctx, dest, b)
	}

	time.Sleep(time.Second)
	cancel()

	if v := atomic.LoadUint32(&count); v != 1 {
		t.Error("count: ", v)
	}
	if v := atomic.LoadUint32(&msgCount); v != 6 {
		t.Error("msgCount: ", v)
	}
}
