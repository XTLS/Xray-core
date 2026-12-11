package internet

import (
	"context"
	stdnet "net"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
)

func TestDialWithLocalAddr(t *testing.T) {
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer listener.Close()
	port := net.Port(listener.Addr().(*stdnet.TCPAddr).Port)

	conn, err := DialSystem(context.Background(), net.TCPDestination(net.LocalHostIP, port), nil)
	common.Must(err)
	if r := cmp.Diff(conn.RemoteAddr().String(), "127.0.0.1:"+port.String()); r != "" {
		t.Error(r)
	}
	conn.Close()
}

type redirectTestHandler struct {
	targets chan net.Destination
}

func (h *redirectTestHandler) Start() error { return nil }

func (h *redirectTestHandler) Close() error { return nil }

func (h *redirectTestHandler) Tag() string { return "redirect-test" }

func (h *redirectTestHandler) Dispatch(ctx context.Context, _ *buf.Link) {
	h.targets <- session.OutboundsFromContext(ctx)[len(session.OutboundsFromContext(ctx))-1].Target
}

func (h *redirectTestHandler) SenderSettings() *serial.TypedMessage { return nil }

func (h *redirectTestHandler) ProxySettings() *serial.TypedMessage { return nil }

var _ outbound.Handler = (*redirectTestHandler)(nil)

func TestRedirectOutboundsIsolation(t *testing.T) {
	outbounds := make([]*session.Outbound, 1, 4)
	parent := session.ContextWithOutbounds(context.Background(), outbounds)
	handler := &redirectTestHandler{targets: make(chan net.Destination, 2)}

	tcpTarget := net.TCPDestination(net.LocalHostIP, 10002)
	udpTarget := net.UDPDestination(net.LocalHostIP, 10003)
	tcpConn := redirect(parent, tcpTarget, "tcp", handler)
	udpConn := redirect(parent, udpTarget, "udp", handler)
	defer tcpConn.Close()
	defer udpConn.Close()

	seenTCP, seenUDP := false, false
	for range 2 {
		got := <-handler.targets
		switch {
		case cmp.Equal(got, tcpTarget):
			seenTCP = true
		case cmp.Equal(got, udpTarget):
			seenUDP = true
		default:
			t.Fatalf("unexpected redirect target: %s", got)
		}
	}
	if !seenTCP || !seenUDP {
		t.Fatalf("redirect targets were not isolated: seenTCP=%v, seenUDP=%v", seenTCP, seenUDP)
	}
}
