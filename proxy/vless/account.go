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
	DefaultPluxConnections     = 2
	DefaultPluxDedupWindow     = 1024
	DefaultPluxQueuePackets    = 32
	DefaultPluxIdleTimeoutMs   = 60000
	DefaultPluxRetryIntervalMs = 1000
	DefaultPluxMaxPacketBytes  = 8192
	MaxPluxConnections         = 8
	MaxPluxDedupWindow         = 4096
	MaxPluxQueuePackets        = 1024
	MaxPluxPacketBytes         = 8192
	MaxPluxIdleTimeoutMs       = 3600000
	MaxPluxRetryIntervalMs     = 60000
)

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

func NormalizeForFlow(config *Multiplex, flow string) (*Multiplex, error) {
	if config == nil {
		config = &Multiplex{}
	}
	config = proto.Clone(config).(*Multiplex)
	if err := validateMultiplexPools(config); err != nil {
		return nil, err
	}
	if flow == XTS || flow == XTS+"-udp443" {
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
		if flow == XTS+"-udp443" {
			config.XudpProxyUDP443 = "allow"
		} else if config.XudpProxyUDP443 == "" {
			config.XudpProxyUDP443 = "reject"
		} else if config.XudpProxyUDP443 == "skip" {
			return nil, errors.New(`xtls-rprx-switch doesn't support "xudpProxyUDP443":"skip"`)
		}
		if config.Plux == nil {
			config.Plux = &Plux{}
		}
	}
	if err := normalizePluxConfig(config.Plux); err != nil {
		return nil, err
	}
	return config, nil
}

func (config *Multiplex) PluxEnabled() bool {
	if config == nil || config.Plux == nil {
		return true
	}
	return config.Plux.Enabled == nil || *config.Plux.Enabled
}

func (config *Multiplex) NormalizeConfig() (*Multiplex, error) {
	if config == nil {
		return nil, nil
	}
	c := proto.Clone(config).(*Multiplex)
	if err := validateMultiplexPools(c); err != nil {
		return nil, err
	}
	if c.MaxInnerConns == 0 && c.XudpMaxInnerConns == 0 && c.Plux == nil {
		return nil, nil
	}
	if c.MaxReuseTimes == 0 {
		c.MaxReuseTimes = 1024
	}
	if c.XudpMaxReuseTimes == 0 {
		c.XudpMaxReuseTimes = 1024
	}
	normalized, err := NormalizeForFlow(c, "")
	if err != nil {
		return nil, err
	}
	return normalized, nil
}
