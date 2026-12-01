package inbound

import "github.com/xtls/xray-core/common/protocol"

type DetourConfig struct {
	To string `json:"to,omitempty"`
}

type DefaultConfig struct {
	Level uint32 `json:"level,omitempty"`
}

type Config struct {
	User    []*protocol.User `json:"user,omitempty"`
	Default *DefaultConfig   `json:"default,omitempty"`
}

func (x *Config) GetDefault() *DefaultConfig {
	if x != nil {
		return x.Default
	}
	return nil
}

// GetDefaultValue returns default settings of DefaultConfig.
func (c *Config) GetDefaultValue() *DefaultConfig {
	if c.GetDefault() == nil {
		return &DefaultConfig{}
	}
	return c.Default
}
