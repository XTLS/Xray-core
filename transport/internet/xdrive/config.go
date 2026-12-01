package xdrive

import "github.com/xtls/xray-core/transport/internet/splithttp"

type Config struct {
	RemoteFolder      string                `json:"remoteFolder,omitempty"`
	Service           string                `json:"service,omitempty"`
	Secrets           []string              `json:"secrets,omitempty"`
	SegmentBytes      uint32                `json:"segmentBytes,omitempty"`
	FlushIntervalMs   uint32                `json:"flushIntervalMs,omitempty"`
	PollIntervalMs    uint32                `json:"pollIntervalMs,omitempty"`
	MaxPollIntervalMs uint32                `json:"maxPollIntervalMs,omitempty"`
	SessionTtlSeconds uint32                `json:"sessionTtlSeconds,omitempty"`
	Concurrency       uint32                `json:"concurrency,omitempty"`
	EagerWindowMs     uint32                `json:"eagerWindowMs,omitempty"`
	HoleTimeoutMs     uint32                `json:"holeTimeoutMs,omitempty"`
	Template          string                `json:"template,omitempty"`
	Xmux              *splithttp.XmuxConfig `json:"xmux,omitempty"`
	S3                *S3Config             `json:"s3,omitempty"`
}

type S3Config struct {
	Endpoint  string `json:"endpoint,omitempty"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	PathStyle bool   `json:"pathStyle,omitempty"`
}

func (x *Config) GetService() string {
	if x != nil {
		return x.Service
	}
	return ""
}

func (x *Config) GetXmux() *splithttp.XmuxConfig {
	if x != nil {
		return x.Xmux
	}
	return nil
}
