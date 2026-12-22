package udphop

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewUDPHopConn(ctx, c, dest, dialer)
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return nil, errors.New("udphop: client only")
}

type Config struct {
	Local       bool     `json:"local,omitempty"`
	Remote      bool     `json:"remote,omitempty"`
	RemoteOnce  bool     `json:"remoteOnce,omitempty"`
	IntervalMin int64    `json:"intervalMin,omitempty"`
	IntervalMax int64    `json:"intervalMax,omitempty"`
	RemoteIPs   []string `json:"remoteIPs,omitempty"`
	RemotePorts []uint32 `json:"remotePorts,omitempty"`
}
