package turn

import (
	"context"
	"net"

	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(_ xnet.PacketConn, dest *xnet.Destination, dialer *finalmask.Dialer) (xnet.PacketConn, error) {
	if c == nil {
		return nil, errors.New("turn: missing config")
	}
	peer, err := resolvePeer(dest, dialer)
	if err != nil {
		return nil, err
	}
	a, err := entryOf(c).acquire(dialer)
	if err != nil {
		return nil, err
	}
	return a.newConn(peer), nil
}

func (c *Config) WrapPacketConnServer(xnet.PacketConn, net.Addr, *finalmask.ListenConfig) (xnet.PacketConn, error) {
	return nil, errors.New("turn: client only")
}

func resolvePeer(dest *xnet.Destination, dialer *finalmask.Dialer) (*net.UDPAddr, error) {
	if dest == nil || !dest.IsValid() || dest.Port == 0 {
		return nil, errors.New("turn: invalid destination")
	}
	if dest.Address.Family().IsIP() {
		return &net.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)}, nil
	}
	domain := dest.Address.Domain()
	if dialer != nil && dialer.DialUDP != nil {
		if conn, err := dialer.DialUDP(*dest); err == nil {
			addr, ok := conn.RemoteAddr().(*net.UDPAddr)
			_ = conn.Close()
			if ok && addr != nil && addr.IP != nil && !addr.IP.IsUnspecified() {
				return &net.UDPAddr{IP: addr.IP, Port: addr.Port}, nil
			}
		}
	}
	ips, err := net.DefaultResolver.LookupIPAddr(context.Background(), domain)
	if err != nil {
		return nil, errors.New("turn: resolve ", domain).Base(err)
	}
	for _, ip := range ips {
		if ip.IP != nil {
			return &net.UDPAddr{IP: ip.IP, Port: int(dest.Port)}, nil
		}
	}
	return nil, errors.New("turn: no address for ", domain)
}
