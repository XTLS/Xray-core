package shadowsocks_2022

import (
	"bytes"
	"context"
	"encoding/base64"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
)

type ServerConfig struct {
	Method  string        `json:"method,omitempty"`
	Key     string        `json:"key,omitempty"`
	Email   string        `json:"email,omitempty"`
	Level   int32         `json:"level,omitempty"`
	Network []net.Network `json:"network,omitempty"`
}

type MultiUserServerConfig struct {
	Method  string           `json:"method,omitempty"`
	Key     string           `json:"key,omitempty"`
	Users   []*protocol.User `json:"users,omitempty"`
	Network []net.Network    `json:"network,omitempty"`
}

type RelayDestination struct {
	Key     string          `json:"key,omitempty"`
	Address *net.IPOrDomain `json:"address,omitempty"`
	Port    uint32          `json:"port,omitempty"`
	Email   string          `json:"email,omitempty"`
	Level   int32           `json:"level,omitempty"`
}

type RelayServerConfig struct {
	Method       string              `json:"method,omitempty"`
	Key          string              `json:"key,omitempty"`
	Destinations []*RelayDestination `json:"destinations,omitempty"`
	Network      []net.Network       `json:"network,omitempty"`
}

type Account struct {
	Key string `json:"key,omitempty"`
}

func (x *Account) GetKey() string {
	if x != nil {
		return x.Key
	}
	return ""
}

type ClientConfig struct {
	Address *net.IPOrDomain `json:"address,omitempty"`
	Port    uint32          `json:"port,omitempty"`
	Method  string          `json:"method,omitempty"`
	Key     string          `json:"key,omitempty"`
}

// MemoryAccount is an account type converted from Account.
type MemoryAccount struct {
	Key []byte

	Ctx    context.Context
	Cancel context.CancelFunc
}

// AsAccount implements protocol.AsAccount.
func (u *Account) AsAccount() (protocol.Account, error) {
	keyStr := u.GetKey()
	raw, err := base64.StdEncoding.DecodeString(keyStr)
	if err != nil {
		raw = []byte(keyStr)
	}
	return &MemoryAccount{
		Key: raw,
	}, nil
}

// Equals implements protocol.Account.Equals().
func (a *MemoryAccount) Equals(another protocol.Account) bool {
	if account, ok := another.(*MemoryAccount); ok {
		return bytes.Equal(a.Key, account.Key)
	}
	return false
}
