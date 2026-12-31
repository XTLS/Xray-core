package conf

import (
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/tsubasa"
	"github.com/xtls/xray-core/proxy/tsubasa/tunnel"
	"google.golang.org/protobuf/proto"
)

type TsubasaClientConfig struct {
	Address    Address   `json:"address"`
	Port       uint16    `json:"port"`
	Level      uint32    `json:"level"`
	Email      string    `json:"email"`
	Password   string    `json:"password"`
	Look       string    `json:"look"`
	ServerName string    `json:"serverName"`
	MTU        uint32    `json:"mtu"`
	MaxRate    Bandwidth `json:"maxRate"`
}

// Build implements Buildable.
func (c *TsubasaClientConfig) Build() (proto.Message, error) {
	if c.Address.Address == nil {
		return nil, errors.New(`Tsubasa: "address" is not set`)
	}
	if c.Port == 0 {
		return nil, errors.New(`Tsubasa: "port" is not set`)
	}
	if c.Password == "" {
		return nil, errors.New(`Tsubasa: "password" is not set`)
	}
	config := &tsubasa.ClientConfig{
		Server: &protocol.ServerEndpoint{
			Address: c.Address.Build(),
			Port:    uint32(c.Port),
			User: &protocol.User{
				Level:   c.Level,
				Email:   c.Email,
				Account: serial.ToTypedMessage(&tsubasa.Account{Password: c.Password}),
			},
		},
		ServerName: c.ServerName,
		Mtu:        c.MTU,
	}
	switch strings.ToLower(c.Look) {
	case "", "obfs":
		config.Look = tsubasa.Look_Obfs
	case "none":
		config.Look = tsubasa.Look_None
	case "obfs-tls":
		config.Look = tsubasa.Look_ObfsTls
	case "quic":
		config.Look = tsubasa.Look_Quic
		if c.ServerName == "" {
			return nil, errors.New(`Tsubasa: "look": "quic" requires "serverName", the HTTP/3 site that the client pretends to visit`)
		}
	default:
		return nil, errors.New(`Tsubasa: unknown "look" `, c.Look)
	}
	var err error
	if config.MaxRate, err = c.MaxRate.Bps(); err != nil {
		return nil, errors.New(`Tsubasa: invalid "maxRate"`).Base(err)
	}
	if err := checkTsubasaMTU(c.MTU); err != nil {
		return nil, err
	}
	return config, nil
}

type TsubasaUserConfig struct {
	Password string `json:"password"`
	Level    uint32 `json:"level"`
	Email    string `json:"email"`
}

type TsubasaServerConfig struct {
	Users   []*TsubasaUserConfig `json:"users"`
	Clients []*TsubasaUserConfig `json:"clients"`
	MTU     uint32               `json:"mtu"`
	MaxRate Bandwidth            `json:"maxRate"`
	Site    string               `json:"site"`
}

// Build implements Buildable.
func (c *TsubasaServerConfig) Build() (proto.Message, error) {
	if c.Clients != nil {
		c.Users = c.Clients
	}
	config := &tsubasa.ServerConfig{Mtu: c.MTU, Site: c.Site}
	passwords := make(map[string]bool)
	for _, user := range c.Users {
		if user.Password == "" {
			return nil, errors.New(`Tsubasa: "password" of user `, user.Email, ` is not set`)
		}
		if passwords[user.Password] {
			return nil, errors.New(`Tsubasa: two users have the same "password"`)
		}
		passwords[user.Password] = true
		config.Users = append(config.Users, &protocol.User{
			Level:   user.Level,
			Email:   user.Email,
			Account: serial.ToTypedMessage(&tsubasa.Account{Password: user.Password}),
		})
	}
	var err error
	if config.MaxRate, err = c.MaxRate.Bps(); err != nil {
		return nil, errors.New(`Tsubasa: invalid "maxRate"`).Base(err)
	}
	if c.Site != "" {
		if _, err := net.ParseDestination("udp:" + c.Site); err != nil {
			return nil, errors.New(`Tsubasa: "site" is not host:port`).Base(err)
		}
	}
	if err := checkTsubasaMTU(c.MTU); err != nil {
		return nil, err
	}
	return config, nil
}

func checkTsubasaMTU(mtu uint32) error {
	if mtu != 0 && (mtu < tunnel.MinMTU || mtu > tunnel.MaxMTU) {
		return errors.New(`Tsubasa: "mtu", the maximum size of a UDP payload, must be from `, tunnel.MinMTU, " to ", tunnel.MaxMTU)
	}
	return nil
}
