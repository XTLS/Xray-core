package realm

import (
	"context"
	"strconv"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func (c *Config) WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewConnClient(ctx, dialer.Owner(), c, conn)
}

func (c *Config) WrapPacketConnServer(ctx context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConnServer(ctx, c, conn)
}

type Family int32

const (
	Family_Dual Family = 0
	Family_V4   Family = 1
	Family_V6   Family = 2
)

func (x Family) String() string {
	switch x {
	case Family_Dual:
		return "Dual"
	case Family_V4:
		return "V4"
	case Family_V6:
		return "V6"
	}
	return strconv.Itoa(int(x))
}

type PortMapping struct {
	Enabled  bool  `json:"enabled,omitempty"`
	Timeout  int64 `json:"timeout,omitempty"`
	Lifetime int64 `json:"lifetime,omitempty"`
}

type Config struct {
	Scheme      string       `json:"scheme,omitempty"`
	Host        string       `json:"host,omitempty"`
	Port        string       `json:"port,omitempty"`
	Token       string       `json:"token,omitempty"`
	ID          string       `json:"id,omitempty"`
	StunServers []string     `json:"stunServers,omitempty"`
	TlsConfig   *tls.Config  `json:"tlsConfig,omitempty"`
	IPMode      string       `json:"ipMode,omitempty"`
	PortMapping *PortMapping `json:"portMapping,omitempty"`
}
