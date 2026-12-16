package inbound

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type pausedUDPInbound struct{}

func (pausedUDPInbound) Network() []net.Network { return []net.Network{net.Network_UDP} }

func (pausedUDPInbound) Process(ctx context.Context, _ net.Network, _ stat.Connection, _ routing.Dispatcher) error {
	<-ctx.Done()
	return nil
}

func TestUDPSessionBurst(t *testing.T) {
	local := net.UDPDestination(net.LocalHostIP, 1234)
	source := net.UDPDestination(net.LocalHostIP, 5678)
	listener := &udpListener{
		ctx: t.Context(),
		worker: &inboundWorker{
			gateway: local,
			handler: &AlwaysOnInboundHandler{Proxy: pausedUDPInbound{}},
		},
		local:      local,
		activeConn: make(map[net.Destination]*udpSessionConn),
	}

	// Queue a 60 KiB burst before the session starts reading.
	const packets = 48
	for i := range packets {
		payload := buf.New()
		payload.Extend(1280)[0] = byte(i)
		listener.handlePacket(&udp.Packet{Source: source, Payload: payload})
	}
	conn := listener.activeConn[source]
	defer conn.Close()
	batch, err := conn.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(batch)
	if len(batch) != packets {
		t.Fatalf("received %d of %d datagrams", len(batch), packets)
	}
	for i, packet := range batch {
		if packet.Len() != 1280 || packet.Byte(0) != byte(i) {
			t.Fatalf("unexpected datagram at index %d", i)
		}
	}
}
