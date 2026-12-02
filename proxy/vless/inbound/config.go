package inbound

import "github.com/xtls/xray-core/common/protocol"

type Fallback struct {
	Name string `json:"name,omitempty"`
	Alpn string `json:"alpn,omitempty"`
	Path string `json:"path,omitempty"`
	Type string `json:"type,omitempty"`
	Dest string `json:"dest,omitempty"`
	Xver uint64 `json:"xver,omitempty"`
}

type Config struct {
	UserFlow     string           `json:"userFlow,omitempty"`
	UserTestseed []uint32         `json:"userTestseed,omitempty"`
	Users        []*protocol.User `json:"users,omitempty"`
	Fallbacks    []*Fallback      `json:"fallbacks,omitempty"`
	Decryption   string           `json:"decryption,omitempty"`
	XorMode      uint32           `json:"xorMode,omitempty"`
	SecondsFrom  int64            `json:"secondsFrom,omitempty"`
	SecondsTo    int64            `json:"secondsTo,omitempty"`
	Padding      string           `json:"padding,omitempty"`
}
