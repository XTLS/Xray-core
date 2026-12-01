package loopback

import "github.com/xtls/xray-core/app/proxyman"

type Config struct {
	InboundTag string                   `json:"inboundTag,omitempty"`
	Sniffing   *proxyman.SniffingConfig `json:"sniffing,omitempty"`
}
