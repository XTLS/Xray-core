package httpupgrade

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
type Config struct {
	Host                string            `json:"host,omitempty"`
	Path                string            `json:"path,omitempty"`
	Header              map[string]string `json:"header,omitempty"`
	AcceptProxyProtocol bool              `json:"acceptProxyProtocol,omitempty"`
	Ed                  uint32            `json:"ed,omitempty"`
}
