package vless

import (
	"context"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
)

type Reverse struct {
	Tag      string                   `json:"tag,omitempty"`
	Sniffing *proxyman.SniffingConfig `json:"sniffing,omitempty"`
}

type Account struct {
	// ID of the account, in the form of a UUID, e.g., "66ad4540-b58c-4ad2-9926-ea63445a9b57".
	Id string `json:"id,omitempty"`
	// Flow settings. May be "xtls-rprx-vision".
	Flow       string   `json:"flow,omitempty"`
	Encryption string   `json:"encryption,omitempty"`
	XorMode    uint32   `json:"xorMode,omitempty"`
	Seconds    uint32   `json:"seconds,omitempty"`
	Padding    string   `json:"padding,omitempty"`
	Reverse    *Reverse `json:"reverse,omitempty"`
	Testpre    uint32   `json:"testpre,omitempty"`
	Testseed   []uint32 `json:"testseed,omitempty"`
}

type Multiplex struct {
	MaxInnerConns     int32  `json:"maxInnerConns,omitempty"`
	XudpMaxInnerConns int32  `json:"xudpMaxInnerConns,omitempty"`
	XudpProxyUDP443   string `json:"xudpProxyUDP443,omitempty"`
	MaxReuseTimes     int32  `json:"maxReuseTimes,omitempty"`
	XudpMaxReuseTimes int32  `json:"xudpMaxReuseTimes,omitempty"`
}

func (x *Multiplex) GetMaxInnerConns() int32 {
	if x != nil {
		return x.MaxInnerConns
	}
	return 0
}

func (x *Multiplex) GetXudpMaxInnerConns() int32 {
	if x != nil {
		return x.XudpMaxInnerConns
	}
	return 0
}

func (x *Multiplex) GetXudpProxyUDP443() string {
	if x != nil {
		return x.XudpProxyUDP443
	}
	return ""
}

func (x *Multiplex) GetMaxReuseTimes() int32 {
	if x != nil {
		return x.MaxReuseTimes
	}
	return 0
}

func (x *Multiplex) GetXudpMaxReuseTimes() int32 {
	if x != nil {
		return x.XudpMaxReuseTimes
	}
	return 0
}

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
// NormalizeConfig applies pool defaults in place and returns nil when both pools are off.
func (config *Multiplex) NormalizeConfig() (*Multiplex, error) {
	if config.MaxInnerConns < 0 || config.XudpMaxInnerConns < 0 || config.MaxReuseTimes < 0 || config.XudpMaxReuseTimes < 0 {
		return nil, errors.New(`multiplex "maxInnerConns", "xudpMaxInnerConns", "maxReuseTimes" and "xudpMaxReuseTimes" must be non-negative`)
	}
	switch config.XudpProxyUDP443 {
	case "", "reject", "allow", "skip":
	default:
		return nil, errors.New(`unknown "xudpProxyUDP443": `, config.XudpProxyUDP443)
	}
	if config.MaxInnerConns == 0 && config.XudpMaxInnerConns == 0 {
		return nil, nil
	}
	if config.MaxReuseTimes == 0 {
		config.MaxReuseTimes = 1024
	}
	if config.XudpMaxReuseTimes == 0 {
		config.XudpMaxReuseTimes = 1024
	}
	return config, nil
}
