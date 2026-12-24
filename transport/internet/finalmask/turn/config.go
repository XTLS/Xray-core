package turn

import (
	"context"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, _ net.PacketConn, dest *net.Destination, fm *internet.FinalMask) (net.PacketConn, error) {
	if c == nil || len(c.Servers) == 0 || fm == nil {
		return nil, errors.New("turn: missing UDP server or dialer")
	}
	ctx, cancel := xctx.ContextWithParents(ctx, fm.OwnerCtx)
	defer cancel()
	ip, err := resolvePeerIP(ctx, dest, fm.SocketSettings.GetDomainStrategy())
	if err != nil {
		return nil, err
	}
	peer := &net.UDPAddr{IP: ip, Port: int(dest.Port)}
	var lastErr error
	for _, server := range c.Servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s, err := server.endpoint()
		if err != nil {
			lastErr = err
			continue
		}
		conn, err := c.dialUDP(ctx, fm, s, server, peer)
		if err == nil {
			return conn, nil
		}
		lastErr = errors.New("turn: UDP relay via ", s.address()).Base(err)
	}
	return nil, lastErr
}

func (c *Config) WrapPacketConnServer(context.Context, net.PacketConn) (net.PacketConn, error) {
	return nil, errors.New("turn: client only")
}

// TURN requires a peer IP. Resolve it without dialing the peer through dialerProxy.
func resolvePeerIP(ctx context.Context, dest *net.Destination, strategy internet.DomainStrategy) (net.IP, error) {
	if dest == nil || !dest.IsValid() || dest.Address == nil || dest.Port == 0 {
		return nil, errors.New("turn: invalid destination")
	}
	if dest.Address.Family().IsIP() {
		return dest.Address.IP(), nil
	}
	domain := dest.Address.Domain()
	if strategy.HasStrategy() {
		ips, err := internet.LookupForIP(ctx, domain, strategy, nil)
		if err == nil {
			return ips[dice.Roll(len(ips))], nil
		}
		if strategy.ForceIP() {
			return nil, errors.New("turn: resolve ", domain).Base(err)
		}
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", domain)
	if err != nil {
		return nil, errors.New("turn: resolve ", domain).Base(err)
	}
	if len(ips) == 0 {
		return nil, errors.New("turn: no address for ", domain)
	}
	return ips[0], nil
}
