package xdns

import (
	"context"
	"errors"
	"net"

	"github.com/xtls/xray-core/transport/internet/finalmask"
)

type Resolver interface {
	Addr() *net.UDPAddr
	Read(p []byte) (int, error)
	Send(p []byte)
	Close()
}

func NewResolver(ctx context.Context, config *ResolverProto, dialer *finalmask.Dialer) (Resolver, error) {
	switch config.Type {
	case "tcp":
		return NewTCPResolver(ctx, config, dialer)
	case "udp":
		return NewUDPResolver(ctx, config, dialer)
	case "https":
		return NewDOHResolver(ctx, config, dialer)
	default:
		return nil, errors.New("unknown type")
	}
}
