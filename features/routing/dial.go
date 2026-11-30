package routing

import (
	"context"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
)

// Dial attaches a net.Conn consumer to a routed link.
func Dial(ctx context.Context, dispatcher Dispatcher, dest net.Destination) (net.Conn, error) {
	if !dest.IsValid() {
		panic("Dispatcher: Invalid destination.")
	}
	limit := policy.BufferPolicyFromContext(ctx).PerConnection
	// The connection and the selected handler own closing their endpoints.
	// Use the caller's context for routing, including any timeout-only policy.
	uplink := buf.NewInbox(context.Background(), limit)
	downlink := buf.NewInbox(context.Background(), limit)
	output := cnc.ConnectionOutputMulti(downlink)
	if dest.Network != net.Network_TCP {
		output = cnc.ConnectionOutputMultiUDP(downlink)
	}
	conn := cnc.NewConnection(cnc.ConnectionInputMulti(uplink), output)
	go func() {
		if err := dispatcher.DispatchLink(ctx, dest, &transport.Link{Reader: uplink, Writer: downlink}); err != nil {
			uplink.Interrupt()
			downlink.Interrupt()
		}
	}()
	return conn, nil
}
