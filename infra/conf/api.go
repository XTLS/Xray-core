package conf

import "github.com/xtls/xray-core/app/api/config"

type APIConfig struct {
	Tag    string `json:"tag"`
	Listen string `json:"listen"`
	Token  string `json:"token"`
}

func (c *APIConfig) Build() (*config.Config, error) {
	result := &config.Config{Tag: c.Tag, Listen: c.Listen, Token: c.Token}
	return result, result.Validate()
}
