package masque

import "github.com/xtls/xray-core/common/protocol"

type ClientConfig struct {
	Server    *protocol.ServerEndpoint `json:"server,omitempty"`
	RemoteDns []string                 `json:"remoteDns,omitempty"`
}

type Account struct {
	Password string `json:"password,omitempty"`
}

type ServerConfig struct {
	Users   []*protocol.User `json:"users,omitempty"`
	Address []string         `json:"address,omitempty"`
	Mtu     uint32           `json:"mtu,omitempty"`
}
