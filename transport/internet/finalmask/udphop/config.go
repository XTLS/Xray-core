package udphop

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(conn net.PacketConn, dest *net.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return NewUDPHopConn(c, dest, dialer)
}

func (c *Config) WrapPacketConnServer(conn net.PacketConn, addr net.Addr, lc *finalmask.ListenConfig) (net.PacketConn, error) {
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
