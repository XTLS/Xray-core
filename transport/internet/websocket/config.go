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

// GetRequestHeader returns the headers of the user, the rest is that of the browser unless there is a User-Agent among them.
func (c *Config) GetRequestHeader(browser string, variant string) http.Header {
	header := http.Header{}
	for k, v := range c.Header {
		header.Add(k, v)
	}
	if len(header.Values("User-Agent")) == 0 {
		header.Set("User-Agent", browser)
	}
	utils.TryDefaultHeadersWith(header, variant)
	return header
}
