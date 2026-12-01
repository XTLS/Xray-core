package xdns

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func (c *Config) WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewClient(ctx, c, dialer)
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewServer(c, conn)
}

type DomainProto struct {
	Name       string  `json:"name,omitempty"`
	LenLimit   int32   `json:"lenLimit,omitempty"`
	LabelLimit int32   `json:"labelLimit,omitempty"`
	Types      []int32 `json:"types,omitempty"`
	Edns0      int32   `json:"edns0,omitempty"`
	Alphabet   string  `json:"alphabet,omitempty"`
}

type ResolverProto struct {
	Type       string               `json:"type,omitempty"`
	Addr       string               `json:"addr,omitempty"`
	Worker     int32                `json:"worker,omitempty"`
	TlsConfig  *tls.Config          `json:"tlsConfig,omitempty"`
	QuicConfig *internet.QuicParams `json:"quicConfig,omitempty"`
}

type Config struct {
	Domains   []*DomainProto   `json:"domains,omitempty"`
	Resolvers []*ResolverProto `json:"resolvers,omitempty"`
	ExtraPoll int32            `json:"extraPoll,omitempty"`
}
