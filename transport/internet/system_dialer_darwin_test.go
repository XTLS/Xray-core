package internet

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func TestAvoidDarwinTunUDPPort(t *testing.T) {
	var lc net.ListenConfig

	for _, addr := range []string{"0.0.0.0:0", "[::]:0"} {
		first, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			t.Fatalf("ListenPacket(%s): %v", addr, err)
		}
		firstPort := first.LocalAddr().(*net.UDPAddr).Port

		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
			Name:   "tun",
			Source: net.UDPDestination(net.ParseAddress("169.254.10.1"), net.Port(firstPort)),
		})
		got, err := avoidDarwinTunUDPPort(ctx, first, func() (net.PacketConn, error) {
			return lc.ListenPacket(context.Background(), "udp", addr)
		})
		if err != nil {
			t.Fatalf("avoidDarwinTunUDPPort(%s): %v", addr, err)
		}
		defer got.Close()

		if gotPort := got.LocalAddr().(*net.UDPAddr).Port; gotPort == firstPort {
			t.Fatalf("%s: expected rebound port != %d, got %d", addr, firstPort, gotPort)
		}
		if err := first.Close(); err == nil {
			t.Fatalf("%s: expected colliding socket to be closed", addr)
		}
	}

	// Non-TUN inbound should not rebind.
	conn, err := lc.ListenPacket(context.Background(), "udp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer conn.Close()
	port := conn.LocalAddr().(*net.UDPAddr).Port
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Name:   "socks",
		Source: net.UDPDestination(net.ParseAddress("127.0.0.1"), net.Port(port)),
	})
	got, err := avoidDarwinTunUDPPort(ctx, conn, func() (net.PacketConn, error) {
		t.Fatal("unexpected rebind for non-TUN inbound")
		return nil, nil
	})
	if err != nil || got != conn {
		t.Fatalf("got (%v, %v), want original conn", got, err)
	}
}
