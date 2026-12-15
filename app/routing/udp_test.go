package routing_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol/udp"
)

type testUDPDispatcher struct {
	OnDispatch func(ctx context.Context, dest net.Destination) (*buf.Link, error)
}

func (d *testUDPDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*buf.Link, error) {
	return d.OnDispatch(ctx, dest)
}

func (d *testUDPDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *buf.Link) error {
	return nil
}

func (d *testUDPDispatcher) Start() error {
	return nil
}

func (d *testUDPDispatcher) Close() error {
	return nil
}

func TestSameDestinationDispatching(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	uplinkReader, uplinkWriter := pipe.New(pipe.WithSizeLimit(1024))
	downlinkReader, downlinkWriter := pipe.New(pipe.WithSizeLimit(1024))

	go func() {
		for {
			data, err := uplinkReader.ReadMultiBuffer()
			if err != nil {
				break
			}
			err = downlinkWriter.WriteMultiBuffer(data)
			common.Must(err)
		}
	}()

	var count uint32
	td := &testUDPDispatcher{
		OnDispatch: func(ctx context.Context, dest net.Destination) (*buf.Link, error) {
			atomic.AddUint32(&count, 1)
			return &buf.Link{Reader: downlinkReader, Writer: uplinkWriter}, nil
		},
	}
	dest := net.UDPDestination(net.LocalHostIP, 53)

	var msgCount uint32
	dispatcher := routing.NewUDPDispatcher(td, func(ctx context.Context, packet *udp.Packet) {
		packet.Payload.Release()
		atomic.AddUint32(&msgCount, 1)
	})
	defer dispatcher.Close()

	for i := 0; i < 6; i++ {
		b := buf.New()
		b.WriteString("abcd")
		_ = dispatcher.Dispatch(ctx, dest, b)
	}

	time.Sleep(time.Second)
	cancel()

	if count != 1 {
		t.Error("count: ", count)
	}
	if v := atomic.LoadUint32(&msgCount); v != 6 {
		t.Error("msgCount: ", v)
	}
}
