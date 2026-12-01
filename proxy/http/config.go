package http

import "github.com/xtls/xray-core/common/protocol"

type Account struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

func (x *Account) GetUsername() string {
	if x != nil {
		return x.Username
	}
	return ""
}

func (x *Account) GetPassword() string {
	if x != nil {
		return x.Password
	}
	return ""
}

// Config for HTTP proxy server.
type ServerConfig struct {
	Accounts         map[string]string `json:"accounts,omitempty"`
	AllowTransparent bool              `json:"allowTransparent,omitempty"`
	UserLevel        uint32            `json:"userLevel,omitempty"`
}

type Header struct {
	Key   string `json:"key,omitempty"`
	Value string `json:"value,omitempty"`
}

// ClientConfig configures the HTTP proxy client.
type ClientConfig struct {
	// Server is the HTTP proxy endpoint.
	Server *protocol.ServerEndpoint `json:"server,omitempty"`
	Header []*Header                `json:"header,omitempty"`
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

func (sc *ServerConfig) HasAccount(username, password string) bool {
	if sc.Accounts == nil {
		return false
	}

	p, found := sc.Accounts[username]
	if !found {
		return false
	}
	return p == password
}
