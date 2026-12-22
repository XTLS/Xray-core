package reality

import (
	"context"
	"crypto/ecdh"
	"crypto/mldsa"
	"io"
	"net"
	"os"
	"time"

	"github.com/xtls/reality"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) GetREALITYConfig() *reality.Config {
	var dialer net.Dialer
	config := &reality.Config{
		DialContext: dialer.DialContext,

		Show: c.Show,
		Type: c.Type,
		Dest: c.Dest,
		Xver: byte(c.Xver),

		MinClientVer: c.MinClientVer,
		MaxClientVer: c.MaxClientVer,
		MaxTimeDiff:  time.Duration(c.MaxTimeDiff) * time.Millisecond,

		NextProtos:                  nil, // should be nil
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,

		KeyLogWriter: KeyLogWriterFromConfig(c),
	}
	var err error
	if config.PrivateKey, err = ecdh.X25519().NewPrivateKey(c.PrivateKey); err != nil {
		panic(err)
	}
	if c.Mldsa65Seed != nil {
		if config.Mldsa65Key, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), c.Mldsa65Seed); err != nil {
			panic(err)
		}
	}
	if c.LimitFallbackUpload != nil {
		config.LimitFallbackUpload.AfterBytes = c.LimitFallbackUpload.AfterBytes
		config.LimitFallbackUpload.BytesPerSec = c.LimitFallbackUpload.BytesPerSec
		config.LimitFallbackUpload.BurstBytesPerSec = c.LimitFallbackUpload.BurstBytesPerSec
	}
	if c.LimitFallbackDownload != nil {
		config.LimitFallbackDownload.AfterBytes = c.LimitFallbackDownload.AfterBytes
		config.LimitFallbackDownload.BytesPerSec = c.LimitFallbackDownload.BytesPerSec
		config.LimitFallbackDownload.BurstBytesPerSec = c.LimitFallbackDownload.BurstBytesPerSec
	}
	config.ServerNames = make(map[string]bool)
	for _, serverName := range c.ServerNames {
		config.ServerNames[serverName] = true
	}
	config.ShortIds = make(map[[8]byte]bool)
	for _, shortId := range c.ShortIds {
		config.ShortIds[*(*[8]byte)(shortId)] = true
	}
	return config
}

func KeyLogWriterFromConfig(c *Config) io.Writer {
	if len(c.MasterKeyLog) <= 0 || c.MasterKeyLog == "none" {
		return nil
	}

	writer, err := os.OpenFile(c.MasterKeyLog, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "failed to open ", c.MasterKeyLog, " as master key log")
	}

	return writer
}

func ConfigFromStreamSettings(settings *internet.MemoryStreamConfig) *Config {
	if settings == nil {
		return nil
	}
	config, ok := settings.SecuritySettings.(*Config)
	if !ok {
		return nil
	}
	return config
}

func init() {
	common.Must(internet.RegisterSecurityConfigCreator("reality", func() interface{} { return new(Config) }))
}

type Config struct {
	Show                  bool           `json:"show,omitempty"`
	Dest                  string         `json:"dest,omitempty"`
	Type                  string         `json:"type,omitempty"`
	Xver                  uint64         `json:"xver,omitempty"`
	ServerNames           []string       `json:"serverNames,omitempty"`
	PrivateKey            []byte         `json:"privateKey,omitempty"`
	MinClientVer          []byte         `json:"minClientVer,omitempty"`
	MaxClientVer          []byte         `json:"maxClientVer,omitempty"`
	MaxTimeDiff           uint64         `json:"maxTimeDiff,omitempty"`
	ShortIds              [][]byte       `json:"shortIds,omitempty"`
	Mldsa65Seed           []byte         `json:"mldsa65Seed,omitempty"`
	LimitFallbackUpload   *LimitFallback `json:"limitFallbackUpload,omitempty"`
	LimitFallbackDownload *LimitFallback `json:"limitFallbackDownload,omitempty"`
	Fingerprint           string         `json:"fingerprint,omitempty"`
	ServerName            string         `json:"serverName,omitempty"`
	PublicKey             []byte         `json:"publicKey,omitempty"`
	ShortId               []byte         `json:"shortId,omitempty"`
	Mldsa65Verify         []byte         `json:"mldsa65Verify,omitempty"`
	SpiderX               string         `json:"spiderX,omitempty"`
	SpiderY               []int64        `json:"spiderY,omitempty"`
	MasterKeyLog          string         `json:"masterKeyLog,omitempty"`
}

type LimitFallback struct {
	AfterBytes       uint64 `json:"afterBytes,omitempty"`
	BytesPerSec      uint64 `json:"bytesPerSec,omitempty"`
	BurstBytesPerSec uint64 `json:"burstBytesPerSec,omitempty"`
}
