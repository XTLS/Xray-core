package masque

import (
	"time"
)

const protocolName = "masque"

const DefaultPath = "/.well-known/masque/ip/*/*/"

func (c *Config) keepAlivePeriod() time.Duration {
	if c.Xmux == nil {
		return 0
	}
	return time.Duration(c.Xmux.HKeepAlivePeriod) * time.Second
}

// NewConfig returns a fresh configuration with transport defaults.
func NewConfig() interface{} {
	return &Config{
		Path: DefaultPath,
	}
}
