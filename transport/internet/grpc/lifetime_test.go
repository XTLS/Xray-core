package grpc_test

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
	gogrpc "google.golang.org/grpc"
	"google.golang.org/grpc/stats"
)

func TestInstanceCloseClosesGRPCClients(t *testing.T) {
	for _, tc := range []struct {
		name      string
		multiMode bool
	}{
		{name: "single"},
		{name: "multi", multiMode: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const service = "lifetime"
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { listener.Close() })
			connections := &connectionTracker{closed: make(chan struct{}, 1)}
			server := gogrpc.NewServer(gogrpc.StatsHandler(connections))
			encoding.RegisterGRPCServiceServerX(server, echoServer{}, service, "Tun", "TunMulti")
			serveDone := make(chan struct{})
			go func() {
				defer close(serveDone)
				_ = server.Serve(listener)
			}()
			t.Cleanup(func() {
				server.Stop()
				<-serveDone
			})

			settings := &grpc.Config{ServiceName: service, MultiMode: tc.multiMode}
			first, firstDialer := newGRPCCore(t, settings)
			_, secondDialer := newGRPCCore(t, settings)
			dest := net.DestinationFromAddr(listener.Addr())
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			t.Cleanup(cancel)
			dial := func(dialer internet.Dialer) net.Conn {
				t.Helper()
				// Handler ownership must not depend on the request context carrying an Instance.
				conn, err := dialer.Dial(ctx, dest)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				return conn
			}
			firstStream := dial(firstDialer)
			firstSibling := dial(firstDialer)
			secondStream := dial(secondDialer)
			checkEcho(t, firstStream, "first")
			checkEcho(t, secondStream, "second")

			if err := firstStream.Close(); err != nil {
				t.Fatal(err)
			}
			checkEcho(t, firstSibling, "sibling")
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}

			select {
			case <-connections.closed:
			case <-time.After(2 * time.Second):
				t.Fatal("core Close left its gRPC connection alive")
			}
			if _, err := firstSibling.Read(make([]byte, 1)); err == nil || ctx.Err() != nil {
				t.Fatalf("expected instance shutdown to end the stream, got %v (context: %v)", err, ctx.Err())
			}
			if conn, err := firstDialer.Dial(ctx, dest); err == nil {
				conn.Close()
				t.Fatal("outbound dial succeeded after instance Close")
			}
			checkEcho(t, secondStream, "still alive")
			checkEcho(t, dial(secondDialer), "new stream")
			if got := connections.opened.Load(); got != 2 {
				t.Fatalf("opened %d connections, want one per instance", got)
			}
		})
	}
}

func newGRPCCore(t *testing.T, settings *grpc.Config) (*core.Instance, internet.Dialer) {
	t.Helper()
	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{serial.ToTypedMessage(&proxyman.OutboundConfig{})},
		Outbound: []*core.OutboundHandlerConfig{{
			Tag:           "grpc",
			ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
				StreamSettings: &internet.StreamConfig{
					ProtocolName: "grpc",
					TransportSettings: []*internet.TransportConfig{{
						ProtocolName: "grpc",
						Settings:     serial.ToTypedMessage(settings),
					}},
				},
			}),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	manager := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	return instance, manager.GetHandler("grpc").(internet.Dialer)
}

func checkEcho(t *testing.T, conn net.Conn, message string) {
	t.Helper()
	if _, err := io.WriteString(conn, message); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(message))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != message {
		t.Fatalf("echo = %q, want %q", got, message)
	}
}

type connectionTracker struct {
	opened atomic.Int32
	closed chan struct{}
}

func (*connectionTracker) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

func (*connectionTracker) HandleRPC(context.Context, stats.RPCStats) {}

func (*connectionTracker) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}

func (c *connectionTracker) HandleConn(_ context.Context, event stats.ConnStats) {
	switch event.(type) {
	case *stats.ConnBegin:
		c.opened.Add(1)
	case *stats.ConnEnd:
		select {
		case c.closed <- struct{}{}:
		default:
		}
	}
}

type echoServer struct {
	encoding.UnimplementedGRPCServiceServer
}

func (echoServer) Tun(stream encoding.GRPCService_TunServer) error {
	return echo(stream)
}

func (echoServer) TunMulti(stream encoding.GRPCService_TunMultiServer) error {
	return echo(stream)
}

func echo[T any](stream interface {
	Recv() (*T, error)
	Send(*T) error
},
) error {
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := stream.Send(msg); err != nil {
			return err
		}
	}
}
