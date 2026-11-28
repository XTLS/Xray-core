package outbound

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet"
)

func (h *Handler) DialNative(ctx context.Context, dialer internet.Dialer) (net.Conn, error) {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || outbounds[len(outbounds)-1].Target.Network != net.Network_TCP ||
		session.TimeoutOnlyFromContext(ctx) {
		return nil, routing.ErrNativeDialUnsupported
	}
	if conn, handled, err := h.multiplex.OpenTCP(ctx); handled {
		return conn, err
	}
	var connection net.Conn
	_, _, err := h.process(ctx, nil, dialer, 0, &connection)
	return connection, err
}
