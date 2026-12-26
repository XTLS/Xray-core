package internet_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	. "github.com/xtls/xray-core/transport/internet"
)

type originalDestinationConn struct {
	net.Conn
	local net.Addr
}

func (c originalDestinationConn) LocalAddr() net.Addr { return c.local }

func TestEBPFOriginalDestination(t *testing.T) {
	conn := originalDestinationConn{
		local: &net.TCPAddr{IP: net.IP{203, 0, 113, 7}, Port: 443},
	}
	want := net.DestinationFromAddr(conn.LocalAddr())
	opts := &SocketConfig{Tproxy: SocketConfig_EBPF, ReceiveOriginalDestAddress: true}
	ctx := CaptureOriginalDestination(context.Background(), conn, opts)
	got, ok := OriginalDestinationFromContext(ctx)
	if !ok || got != want {
		t.Fatalf("original destination = %v, %v; want %v, true", got, ok, want)
	}
	preserved := net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 8443)
	ctx = CaptureOriginalDestination(ContextWithOriginalDestination(ctx, preserved), conn, opts)
	if got, _ := OriginalDestinationFromContext(ctx); got != preserved {
		t.Fatalf("existing original destination was replaced: got %v, want %v", got, preserved)
	}
}
