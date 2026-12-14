package udp_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	. "github.com/xtls/xray-core/transport/internet/udp"
)

type TestDispatcher struct {
	count atomic.Int32
}

func (d *TestDispatcher) DispatchLink(_ context.Context, _ net.Destination, link *buf.Link) error {
	d.count.Add(1)
	return buf.Copy(link.Reader, link.Writer)
}

func TestSameDestinationDispatching(t *testing.T) {
	td := new(TestDispatcher)
	received := make(chan struct{}, 6)
	dispatcher := NewDispatcher(td, func(ctx context.Context, packet *udp.Packet) {
		packet.Payload.Release()
		select {
		case received <- struct{}{}:
		case <-ctx.Done():
		}
	})
	defer dispatcher.RemoveRay()

	dest := net.UDPDestination(net.LocalHostIP, 53)
	for range 6 {
		dispatcher.Dispatch(t.Context(), dest, buf.FromBytes([]byte("abcd")))
	}

	deadline := time.After(5 * time.Second)
	for i := range 6 {
		select {
		case <-received:
		case <-deadline:
			t.Fatalf("received %d of 6 packets", i)
		}
	}
	if got := td.count.Load(); got != 1 {
		t.Fatalf("dispatch count = %d, want 1", got)
	}
}
