package hysteria

import "github.com/xtls/xray-core/common/protocol"

type ClientConfig struct {
	Server *protocol.ServerEndpoint `json:"server,omitempty"`
}

type ServerConfig struct {
	Users []*protocol.User `json:"users,omitempty"`
}
