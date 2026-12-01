package masque

import (
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

const protocolName = "masque"

const DefaultPath = "/.well-known/masque/ip/*/*/"

func (c *Config) keepAlivePeriod() time.Duration {
	if c.Xmux == nil {
		return 0
	}
	return time.Duration(c.Xmux.HKeepAlivePeriod) * time.Second
}

func init() {
	common.Must(internet.RegisterProtocolConfigCreator(protocolName, func() interface{} {
		return &Config{
			Path: DefaultPath,
		}
	}))
}

type Config struct {
	Host    string                `json:"host,omitempty"`
	Path    string                `json:"path,omitempty"`
	Headers map[string]string     `json:"headers,omitempty"`
	Warp    *Warp                 `json:"warp,omitempty"`
	Xmux    *splithttp.XmuxConfig `json:"xmux,omitempty"`
}

type Warp struct {
	PrivateKey []byte   `json:"privateKey,omitempty"`
	PublicKey  []byte   `json:"publicKey,omitempty"`
	Address    []string `json:"address,omitempty"`
}
