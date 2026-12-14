package internet_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/transport/internet"
)

type testUDPDispatcher struct {
	onDispatch func(context.Context, net.Destination, *buf.Link) error
}

func (d *testUDPDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *buf.Link) error {
	return d.onDispatch(ctx, dest, link)
}

func TestSameDestinationDispatching(t *testing.T) {
	var count atomic.Int32
	td := &testUDPDispatcher{onDispatch: func(_ context.Context, _ net.Destination, link *buf.Link) error {
		count.Add(1)
		return buf.Copy(link.Reader, link.Writer)
	}}
	dest := net.UDPDestination(net.LocalHostIP, 53)
	replies := make(chan string, 6)
	dispatcher := internet.NewUDPDispatcher(td, func(_ context.Context, packet *udp.Packet) {
		defer packet.Payload.Release()
		replies <- string(packet.Payload.Bytes())
	})
	defer dispatcher.RemoveRay()
	for i := 0; i < cap(replies); i++ {
		b := buf.New()
		common.Must2(b.WriteString("abcd"))
		dispatcher.Dispatch(t.Context(), dest, b)
	}
	timeout := time.After(3 * time.Second)
	for i := 0; i < cap(replies); i++ {
		select {
		case got := <-replies:
			if got != "abcd" {
				t.Fatalf("reply %d: %q", i, got)
			}
		case <-timeout:
			t.Fatalf("received %d of %d replies", i, cap(replies))
		}
	}
	if got := count.Load(); got != 1 {
		t.Fatalf("dispatched %d times, want 1", got)
	}
}

func TestUDPDispatcherDrainsRepliesAfterUploadFailure(t *testing.T) {
	links := make(chan *buf.Link, 1)
	td := &testUDPDispatcher{onDispatch: func(_ context.Context, _ net.Destination, link *buf.Link) error {
		request, err := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(request)
		if err == nil {
			links <- link
		}
		return err
	}}
	entered := make(chan struct{})
	resume := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	})
	delivered := make(chan string, 2)
	d := internet.NewUDPDispatcher(td, func(_ context.Context, reply *udp.Packet) {
		defer reply.Payload.Release()
		if string(reply.Payload.Bytes()) == "first" {
			close(entered)
			<-resume
		}
		delivered <- string(reply.Payload.Bytes())
	})
	defer d.RemoveRay()
	dest := net.UDPDestination(net.LocalHostIP, 53)
	d.Dispatch(t.Context(), dest, buf.FromBytes([]byte("query")))
	var link *buf.Link
	select {
	case link = <-links:
	case <-time.After(2 * time.Second):
		t.Fatal("route did not receive the query")
	}
	common.Must(link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("first"))}))
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first reply did not reach the callback")
	}
	common.Must(link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("queued"))}))
	common.Interrupt(link.Reader)
	d.Dispatch(t.Context(), dest, buf.FromBytes([]byte("rejected")))
	common.Must(common.Close(link.Writer))
	close(resume)
	for _, want := range []string{"first", "queued"} {
		select {
		case got := <-delivered:
			if got != want {
				t.Fatalf("reply = %q, want %q", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("lost reply %q after upload failure", want)
		}
	}
}
