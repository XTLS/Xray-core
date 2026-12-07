package conf

import (
	"encoding/json"
	"fmt"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/masque"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	vless "github.com/xtls/xray-core/proxy/vless/inbound"
	vmess "github.com/xtls/xray-core/proxy/vmess/inbound"
	"github.com/xtls/xray-core/proxy/wireguard"
)

// BuildInboundUser parses the same user object accepted in the inbound's
// settings. The live settings identify the protocol and its server-wide options.
func BuildInboundUser(settings interface{}, raw json.RawMessage) (*protocol.User, error) {
	var identity struct{ Email string }
	if err := json.Unmarshal(raw, &identity); err != nil {
		return nil, err
	}
	if identity.Email == "" {
		return nil, fmt.Errorf("user email is required")
	}
	switch config := settings.(type) {
	case *vless.Config:
		v, err := (&VLessInboundConfig{Users: []json.RawMessage{raw}, Decryption: "none", Flow: config.UserFlow, Testseed: config.UserTestseed}).Build()
		if err != nil {
			return nil, err
		}
		return v.(*vless.Config).Users[0], nil
	case *vmess.Config:
		v, err := (&VMessInboundConfig{Users: []json.RawMessage{raw}}).Build()
		if err != nil {
			return nil, err
		}
		return v.(*vmess.Config).User[0], nil
	case *trojan.ServerConfig:
		var user TrojanUserConfig
		if err := json.Unmarshal(raw, &user); err != nil {
			return nil, err
		}
		if user.Password == "" {
			return nil, fmt.Errorf("user password is required")
		}
		return user.build(), nil
	case *shadowsocks.ServerConfig:
		var user ShadowsocksUserConfig
		if err := json.Unmarshal(raw, &user); err != nil {
			return nil, err
		}
		return user.build()
	case *shadowsocks_2022.MultiUserServerConfig:
		var user ShadowsocksUserConfig
		if err := json.Unmarshal(raw, &user); err != nil {
			return nil, err
		}
		if user.Address != nil {
			return nil, fmt.Errorf("relay users cannot be added to a multi-user inbound")
		}
		return user.build2022()
	case *hysteria.ServerConfig:
		var user HysteriaUserConfig
		if err := json.Unmarshal(raw, &user); err != nil {
			return nil, err
		}
		if user.Auth == "" {
			return nil, fmt.Errorf("user auth is required")
		}
		return user.build(), nil
	case *masque.ServerConfig:
		var user MasqueUserConfig
		if err := json.Unmarshal(raw, &user); err != nil {
			return nil, err
		}
		return user.build()
	case *wireguard.DeviceConfig:
		var peer WireGuardPeerConfig
		if err := json.Unmarshal(raw, &peer); err != nil {
			return nil, err
		}
		if peer.PublicKey == "" || peer.KeepAlive > 65535 {
			return nil, fmt.Errorf("invalid WireGuard peer")
		}
		return peer.buildUser()
	default:
		return nil, fmt.Errorf("unsupported inbound user configuration")
	}
}

// WithInboundUsers copies the inbound settings with the current users for rollback.
func WithInboundUsers(settings interface{}, users []*protocol.MemoryUser) interface{} {
	current := make([]*protocol.User, 0, len(users))
	for _, user := range users {
		if user != nil {
			current = append(current, &protocol.User{Email: user.Email, Level: user.Level, Account: user.Account})
		}
	}
	switch c := settings.(type) {
	case *vless.Config:
		next := *c
		next.Users = current
		return &next
	case *vmess.Config:
		next := *c
		next.User = current
		return &next
	case *trojan.ServerConfig:
		next := *c
		next.Users = current
		return &next
	case *shadowsocks.ServerConfig:
		next := *c
		next.Users = current
		return &next
	case *shadowsocks_2022.MultiUserServerConfig:
		next := *c
		next.Users = current
		return &next
	case *hysteria.ServerConfig:
		next := *c
		next.Users = current
		return &next
	case *masque.ServerConfig:
		next := *c
		next.Users = current
		return &next
	case *wireguard.DeviceConfig:
		next := *c
		next.Users = current
		return &next
	default:
		return settings
	}
}
