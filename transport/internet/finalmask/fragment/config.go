package fragment

import (
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func (c *Config) WrapConnClient(conn net.Conn, dest *net.Destination, dialer *finalmask.Dialer) (net.Conn, error) {
	return NewConnClient(c, conn, false)
}

func (c *Config) WrapConnServer(conn net.Conn) (net.Conn, error) {
	return NewConnServer(c, conn, true)
}

type Config struct {
	PacketsFrom int64   `json:"packetsFrom,omitempty"`
	PacketsTo   int64   `json:"packetsTo,omitempty"`
	MaxSplitMin int64   `json:"maxSplitMin,omitempty"`
	MaxSplitMax int64   `json:"maxSplitMax,omitempty"`
	LengthsMin  []int64 `json:"lengthsMin,omitempty"`
	LengthsMax  []int64 `json:"lengthsMax,omitempty"`
	DelaysMin   []int64 `json:"delaysMin,omitempty"`
	DelaysMax   []int64 `json:"delaysMax,omitempty"`
}
