package socks

import (
	"strconv"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
)

// AuthType is the authentication type of Socks proxy.
type AuthType int32

const (
	// NO_AUTH is for anonymous authentication.
	AuthType_NO_AUTH AuthType = 0
	// PASSWORD is for username/password authentication.
	AuthType_PASSWORD AuthType = 1
)

func (x AuthType) String() string {
	switch x {
	case AuthType_NO_AUTH:
		return "NO_AUTH"
	case AuthType_PASSWORD:
		return "PASSWORD"
	default:
		return strconv.Itoa(int(x))
	}
}

// Account represents a Socks account.
type Account struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// ServerConfig configures the Socks server.
type ServerConfig struct {
	AuthType   AuthType          `json:"authType,omitempty"`
	Accounts   map[string]string `json:"accounts,omitempty"`
	Address    *net.IPOrDomain   `json:"address,omitempty"`
	UdpEnabled bool              `json:"udpEnabled,omitempty"`
	UserLevel  uint32            `json:"userLevel,omitempty"`
}

// ClientConfig configures the Socks client.
type ClientConfig struct {
	// Server is the SOCKS server endpoint.
	Server *protocol.ServerEndpoint `json:"server,omitempty"`
}

func (a *Account) Equals(another protocol.Account) bool {
	if account, ok := another.(*Account); ok {
		return a.Username == account.Username
	}
	return false
}

func (a *Account) AsAccount() (protocol.Account, error) {
	return a, nil
}

func (c *ServerConfig) HasAccount(username, password string) bool {
	if c.Accounts == nil {
		return false
	}
	storedPassed, found := c.Accounts[username]
	if !found {
		return false
	}
	return storedPassed == password
}
