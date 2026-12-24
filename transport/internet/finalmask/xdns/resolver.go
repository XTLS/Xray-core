package xdns

import (
	"context"
	"errors"
	"net"

	"github.com/xtls/xray-core/transport/internet"
)

type Resolver interface {
	Addr() *net.UDPAddr
	Read(p []byte) (int, error)
	Send(p []byte)
	Close()
}

func NewResolver(ctx context.Context, config *ResolverProto, fm *internet.FinalMask) (Resolver, error) {
	switch config.Type {
	case "tcp":
		return NewTCPResolver(ctx, config, fm)
	case "udp":
		return NewUDPResolver(ctx, config, fm)
	case "https":
		return NewDOHResolver(ctx, config, fm)
	default:
		return nil, errors.New("unknown type")
	}
}
