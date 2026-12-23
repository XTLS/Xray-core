package grpc

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
	g "google.golang.org/grpc"
)

// A server can keep sending even after observing the client's half-close.
// A full net.Conn.Close must still release that single stream, not its peers.
type lifetimeServer struct {
	encoding.UnimplementedGRPCServiceServer
	finished chan struct{}
}

func echoUntilCancel[T any](stream g.BidiStreamingServer[T, T], finished chan struct{}) error {
	defer func() { finished <- struct{}{} }()
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			<-stream.Context().Done()
			return stream.Context().Err()
		}
		if err != nil {
			return err
		}
		if err := stream.Send(msg); err != nil {
			return err
		}
	}
}

func (s *lifetimeServer) Tun(stream encoding.GRPCService_TunServer) error {
	return echoUntilCancel(stream, s.finished)
}

func (s *lifetimeServer) TunMulti(stream encoding.GRPCService_TunMultiServer) error {
	return echoUntilCancel(stream, s.finished)
}

func lifetimeRoundTrip(t *testing.T, c net.Conn, data string) {
	t.Helper()
	if _, err := io.WriteString(c, data); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(data))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != data {
		t.Fatalf("received %q instead of %q", got, data)
	}
}

func TestGRPCStreamLifetime(t *testing.T) {
	for _, multi := range []bool{false, true} {
		t.Run(fmt.Sprintf("multi=%t", multi), func(t *testing.T) {
			s := &lifetimeServer{finished: make(chan struct{}, 2)}
			lis, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := g.NewServer()
			encoding.RegisterGRPCServiceServerX(srv, s, "lifetime", "Tun", "TunMulti")
			defer srv.Stop()
			go srv.Serve(lis)

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			dest := xnet.DestinationFromAddr(lis.Addr())
			d, err := NewDialer(ctx, &internet.MemoryStreamConfig{
				ProtocolName:     "grpc",
				ProtocolSettings: &Config{ServiceName: "lifetime", MultiMode: multi},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer common.Close(d)

			first, err := d.Dial(ctx, dest)
			if err != nil {
				t.Fatal(err)
			}
			peer, err := d.Dial(ctx, dest)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			lifetimeRoundTrip(t, first, "first")
			lifetimeRoundTrip(t, peer, "second")
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-s.finished:
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not release the RPC while the parent context was live")
			}
			if ctx.Err() != nil {
				t.Fatal("parent canceled")
			}
			lifetimeRoundTrip(t, peer, "still alive")
		})
	}
}
