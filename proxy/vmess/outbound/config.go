package outbound

import (
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/vless"
)

type Config struct {
	Receiver  *protocol.ServerEndpoint `json:"receiver,omitempty"`
	Multiplex *vless.Multiplex         `json:"multiplex,omitempty"`
}

func (x *Config) GetMultiplex() *vless.Multiplex {
	if x != nil {
		return x.Multiplex
	}
	return nil
}
