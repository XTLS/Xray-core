package trojan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol"
)

type Account struct {
	Password string `json:"password,omitempty"`
}

func (x *Account) GetPassword() string {
	if x != nil {
		return x.Password
	}
	return ""
}

type Fallback struct {
	Name string `json:"name,omitempty"`
	Alpn string `json:"alpn,omitempty"`
	Path string `json:"path,omitempty"`
	Type string `json:"type,omitempty"`
	Dest string `json:"dest,omitempty"`
	Xver uint64 `json:"xver,omitempty"`
}

type ClientConfig struct {
	Server *protocol.ServerEndpoint `json:"server,omitempty"`
}

type ServerConfig struct {
	Users     []*protocol.User `json:"users,omitempty"`
	Fallbacks []*Fallback      `json:"fallbacks,omitempty"`
}

// MemoryAccount is an account type converted from Account.
type MemoryAccount struct {
	Password string
	Key      []byte

	Ctx    context.Context
	Cancel context.CancelFunc
}

// AsAccount implements protocol.AsAccount.
func (a *Account) AsAccount() (protocol.Account, error) {
	password := a.GetPassword()
	key := hexSha224(password)
	return &MemoryAccount{
		Password: password,
		Key:      key,
	}, nil
}

// Equals implements protocol.Account.Equals().
func (a *MemoryAccount) Equals(another protocol.Account) bool {
	if account, ok := another.(*MemoryAccount); ok {
		return a.Password == account.Password
	}
	return false
}

func hexSha224(password string) []byte {
	buf := make([]byte, 56)
	hash := sha256.New224()
	common.Must2(hash.Write([]byte(password)))
	hex.Encode(buf, hash.Sum(nil))
	return buf
}

func hexString(data []byte) string {
	str := ""
	for _, v := range data {
		str += fmt.Sprintf("%02x", v)
	}
	return str
}
