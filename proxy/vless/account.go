package vless

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
)

// AsAccount implements protocol.Account.AsAccount().
func (a *Account) AsAccount() (protocol.Account, error) {
	id, err := uuid.ParseString(a.Id)
	if err != nil {
		return nil, errors.New("failed to parse ID").Base(err)
	}
	return &MemoryAccount{
		ID:         protocol.NewID(id),
		Flow:       a.Flow,       // needs parser here?
		Encryption: a.Encryption, // needs parser here?
		XorMode:    a.XorMode,
		Seconds:    a.Seconds,
		Padding:    a.Padding,
		Reverse:    a.Reverse,
		Testpre:    a.Testpre,
		Testseed:   a.Testseed,
	}, nil
}

// MemoryAccount is an in-memory form of VLess account.
type MemoryAccount struct {
	// ID of the account.
	ID *protocol.ID
	// Flow of the account. May be "xtls-rprx-vision".
	Flow string

	Encryption string
	XorMode    uint32
	Seconds    uint32
	Padding    string

	Reverse *Reverse

	Testpre  uint32
	Testseed []uint32

	Ctx    context.Context
	Cancel context.CancelFunc
}

// Equals implements protocol.Account.Equals().
func (a *MemoryAccount) Equals(account protocol.Account) bool {
	vlessAccount, ok := account.(*MemoryAccount)
	if !ok {
		return false
	}
	return a.ID.Equals(vlessAccount.ID)
}

func (a *MemoryAccount) ToProto() proto.Message {
	return &Account{
		Id:         a.ID.String(),
		Flow:       a.Flow,
		Encryption: a.Encryption,
		XorMode:    a.XorMode,
		Seconds:    a.Seconds,
		Padding:    a.Padding,
		Reverse:    a.Reverse,
		Testpre:    a.Testpre,
		Testseed:   a.Testseed,
	}
}

const (
	DefaultSwitchAfterBytes    = 16384
	DefaultSwitchAfterDelayMs  = 100
	DefaultSwitchTimeoutMs     = 3000
	DefaultSwitchMaxPending    = 262144
	DefaultPluxConnections     = 2
	DefaultPluxDedupWindow     = 64
	DefaultPluxQueuePackets    = 32
	DefaultPluxIdleTimeoutMs   = 60000
	DefaultPluxRetryIntervalMs = 1000
	DefaultPluxMaxPacketBytes  = 8192
	MaxPluxConnections         = 8
	MaxPluxDedupWindow         = 4096
	MaxPluxQueuePackets        = 1024
	MaxPluxPacketBytes         = 8192
	MaxSwitchPendingBytes      = 64 << 20
	MaxSwitchAfterBytes        = 1 << 30
	MaxSwitchAfterDelayMs      = 3600000
	MaxPluxIdleTimeoutMs       = 3600000
	MaxPluxRetryIntervalMs     = 60000
)

func uint32Ptr(v uint32) *uint32 { return &v }

// validateMultiplexPools validates the base Multiplex fields that are shared by
// XTS normalization and regular multiplex configuration.
func validateMultiplexPools(config *Multiplex) error {
	if config.MaxInnerConns < 0 || config.XudpMaxInnerConns < 0 || config.MaxReuseTimes < 0 || config.XudpMaxReuseTimes < 0 {
		return errors.New(`multiplex "maxInnerConns", "xudpMaxInnerConns", "maxReuseTimes" and "xudpMaxReuseTimes" must be non-negative`)
	}
	switch config.XudpProxyUDP443 {
	case "", "reject", "allow", "skip":
	default:
		return errors.New(`unknown "xudpProxyUDP443": `, config.XudpProxyUDP443)
	}
	return nil
}

func normalizeSwitchConfig(s *Switch) error {
	if s == nil {
		return nil
	}
	if s.AfterBytes == nil {
		s.AfterBytes = uint32Ptr(DefaultSwitchAfterBytes)
	} else if *s.AfterBytes > MaxSwitchAfterBytes {
		return errors.New(`multiplex "switch.afterBytes" must be at most 1073741824`)
	}
	if s.AfterDelayMs == nil {
		s.AfterDelayMs = uint32Ptr(DefaultSwitchAfterDelayMs)
	} else if *s.AfterDelayMs > MaxSwitchAfterDelayMs {
		return errors.New(`multiplex "switch.afterDelayMs" must be at most 3600000`)
	}
	if s.TimeoutMs == 0 {
		s.TimeoutMs = DefaultSwitchTimeoutMs
	}
	if s.TimeoutMs < 100 || s.TimeoutMs > 60000 {
		return errors.New(`multiplex "switch.timeoutMs" must be between 100 and 60000`)
	}
	if s.MaxPendingBytes == 0 {
		s.MaxPendingBytes = DefaultSwitchMaxPending
	}
	if s.MaxPendingBytes > MaxSwitchPendingBytes {
		return errors.New(`multiplex "switch.maxPendingBytes" must be at most 67108864`)
	}
	return nil
}

func normalizePluxConfig(p *Plux) error {
	if p == nil {
		return nil
	}
	if p.Connections == 0 {
		p.Connections = DefaultPluxConnections
	}
	if p.Connections < 2 || p.Connections > MaxPluxConnections {
		return errors.New(`multiplex "plux.connections" must be between 2 and 8`)
	}
	if p.DedupWindow == 0 {
		p.DedupWindow = DefaultPluxDedupWindow
	}
	if p.DedupWindow < 8 || p.DedupWindow > MaxPluxDedupWindow {
		return errors.New(`multiplex "plux.dedupWindow" must be between 8 and 4096`)
	}
	if p.QueuePackets == 0 {
		p.QueuePackets = DefaultPluxQueuePackets
	}
	if p.QueuePackets > MaxPluxQueuePackets {
		return errors.New(`multiplex "plux.queuePackets" must be between 1 and 1024`)
	}
	if p.IdleTimeoutMs == 0 {
		p.IdleTimeoutMs = DefaultPluxIdleTimeoutMs
	}
	if p.IdleTimeoutMs < 100 || p.IdleTimeoutMs > MaxPluxIdleTimeoutMs {
		return errors.New(`multiplex "plux.idleTimeoutMs" must be between 100 and 3600000`)
	}
	if p.RetryIntervalMs == 0 {
		p.RetryIntervalMs = DefaultPluxRetryIntervalMs
	}
	if p.RetryIntervalMs < 50 || p.RetryIntervalMs > MaxPluxRetryIntervalMs {
		return errors.New(`multiplex "plux.retryIntervalMs" must be between 50 and 60000`)
	}
	if p.MaxPacketBytes == 0 {
		p.MaxPacketBytes = DefaultPluxMaxPacketBytes
	}
	if p.MaxPacketBytes < 64 || p.MaxPacketBytes > MaxPluxPacketBytes {
		return errors.New(`multiplex "plux.maxPacketBytes" must be between 64 and 8192`)
	}
	return nil
}

// NormalizeForFlow applies Switch/PLUX defaults and validates their bounds.
// It returns a copy and never mutates the caller's protobuf config. For XTS
// the Mux pools and the Switch/PLUX messages are always materialized.
func NormalizeForFlow(config *Multiplex, flow string) (*Multiplex, error) {
	if config == nil {
		config = &Multiplex{}
	}
	config = proto.Clone(config).(*Multiplex)
	if err := validateMultiplexPools(config); err != nil {
		return nil, err
	}
	if flow == XTS {
		// xtls-rprx-switch always runs over Mux, even without a "multiplex"
		// object in the outbound settings.
		if config.MaxInnerConns == 0 {
			config.MaxInnerConns = 128
		}
		if config.XudpMaxInnerConns == 0 {
			config.XudpMaxInnerConns = 128
		}
		if config.MaxReuseTimes == 0 {
			config.MaxReuseTimes = 1024
		}
		if config.XudpMaxReuseTimes == 0 {
			config.XudpMaxReuseTimes = 1024
		}
		if config.XudpProxyUDP443 == "" {
			config.XudpProxyUDP443 = "reject"
		}
		if config.Switch == nil {
			config.Switch = &Switch{}
		}
		if config.Plux == nil {
			config.Plux = &Plux{}
		}
	}
	if err := normalizeSwitchConfig(config.Switch); err != nil {
		return nil, err
	}
	if err := normalizePluxConfig(config.Plux); err != nil {
		return nil, err
	}
	return config, nil
}

// SwitchEnabled reports whether the flow should use per-stream switching.
func (config *Multiplex) SwitchEnabled() bool {
	if config == nil || config.Switch == nil {
		return true
	}
	return config.Switch.Enabled == nil || *config.Switch.Enabled
}

// PluxEnabled reports whether XUDP datagrams should use PLUX redundancy.
func (config *Multiplex) PluxEnabled() bool {
	if config == nil || config.Plux == nil {
		return true
	}
	return config.Plux.Enabled == nil || *config.Plux.Enabled
}

// NormalizeConfig applies pool defaults and validates the configuration. It
// returns nil when multiplexing is entirely absent.
func (config *Multiplex) NormalizeConfig() (*Multiplex, error) {
	if config == nil {
		return nil, nil
	}
	if err := validateMultiplexPools(config); err != nil {
		return nil, err
	}
	if config.MaxInnerConns == 0 && config.XudpMaxInnerConns == 0 && config.Switch == nil && config.Plux == nil {
		return nil, nil
	}
	if config.MaxReuseTimes == 0 {
		config.MaxReuseTimes = 1024
	}
	if config.XudpMaxReuseTimes == 0 {
		config.XudpMaxReuseTimes = 1024
	}
	normalized, err := NormalizeForFlow(config, "")
	if err != nil {
		return nil, err
	}
	return normalized, nil
}
