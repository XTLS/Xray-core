package websocket

import (
	"net/http"

	"github.com/xtls/xray-core/common/utils"
)

func (c *Config) GetNormalizedPath() string {
	path := c.Path
	if path == "" {
		return "/"
	}
	if path[0] != '/' {
		return "/" + path
	}
	return path
}

func (c *Config) GetRequestHeader() http.Header {
	header := http.Header{}
	for k, v := range c.Header {
		header.Add(k, v)
	}
	utils.TryDefaultHeadersWith(header, "ws")
	return header
}
type Config struct {
	Host                string            `json:"host,omitempty"`
	Path                string            `json:"path,omitempty"` // URL path to the WebSocket service. Empty value means root(/).
	Header              map[string]string `json:"header,omitempty"`
	AcceptProxyProtocol bool              `json:"acceptProxyProtocol,omitempty"`
	Ed                  uint32            `json:"ed,omitempty"`
	HeartbeatPeriod     uint32            `json:"heartbeatPeriod,omitempty"`
}
