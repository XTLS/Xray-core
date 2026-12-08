package conf

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/hysteria"
	hyaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/vmess"
	vmessin "github.com/xtls/xray-core/proxy/vmess/inbound"
	vmessout "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/tsudoku"
	hytransport "github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/reality"
	"google.golang.org/protobuf/proto"
)

// bindTsudokuKey gives the tsudoku masks of a stream the key of the protocol
// they wrap. It must be one the server and every client hold alike: a key
// of the whole server first (REALITY, VLESS Encryption, Shadowsocks 2022,
// WireGuard), else the credential of the only user, since with several the
// server could not tell whose key a connection uses before decoding it.
func bindTsudokuKey(settings proto.Message, ss *internet.StreamConfig, server bool) error {
	if ss == nil {
		return nil
	}
	var key []byte
	for _, masks := range [][]*serial.TypedMessage{ss.Tcpmasks, ss.Udpmasks} {
		for i, m := range masks {
			c, ok := instance(m.GetInstance()).(*tsudoku.Config)
			if !ok {
				continue
			}
			if key == nil {
				b, err := sharedKey(settings, ss, server)
				if err == nil && b == nil {
					err = errors.New("no key to take: use REALITY, VLESS Encryption, Shadowsocks 2022, WireGuard or a single user")
				}
				if err != nil {
					return errors.New("finalmask tsudoku: ").Base(err)
				}
				h := sha256.Sum256(append([]byte("xray finalmask tsudoku\x00"), b...))
				key = h[:]
			}
			c.Key = key
			masks[i] = serial.ToTypedMessage(c)
		}
	}
	return nil
}

func sharedKey(settings proto.Message, ss *internet.StreamConfig, server bool) ([]byte, error) {
	if ss.SecurityType == serial.GetMessageType(&reality.Config{}) {
		s, err := ss.GetEffectiveSecuritySettings()
		if err != nil {
			return nil, err
		}
		r := s.(*reality.Config)
		if server {
			return x25519Public(r.PrivateKey)
		}
		return r.PublicKey, nil
	}
	switch c := settings.(type) {
	case *vlessin.Config:
		if c.Decryption != "none" {
			return vlessEncryptionKey(c.Decryption, true)
		}
		return userKey(c.Users...)
	case *vlessout.Config:
		if a, ok := userAccount(c.GetVnext().GetUser()).(*vless.Account); ok && a.Encryption != "none" {
			return vlessEncryptionKey(a.Encryption, false)
		}
		return userKey(c.GetVnext().GetUser())
	case *shadowsocks_2022.ServerConfig:
		return []byte(c.Key), nil
	case *shadowsocks_2022.MultiUserServerConfig:
		return []byte(c.Key), nil
	case *shadowsocks_2022.ClientConfig: // the server key, then the user's after a colon
		k, _, _ := strings.Cut(c.Key, ":")
		return []byte(k), nil
	case *wireguard.DeviceConfig:
		if server {
			priv, err := hex.DecodeString(c.SecretKey)
			if err != nil {
				return nil, err
			}
			return x25519Public(priv)
		}
		if len(c.Peers) != 1 {
			return nil, errors.New("WireGuard needs exactly one peer")
		}
		return hex.DecodeString(c.Peers[0].PublicKey)
	case *hysteria.ServerConfig:
		return userKey(c.Users...)
	case *hysteria.ClientConfig:
		for _, t := range ss.TransportSettings {
			if h, ok := instance(t.GetTypedSettings()).(*hytransport.Config); ok && h.Auth != "" {
				return []byte(h.Auth), nil
			}
		}
	case *vmessin.Config:
		return userKey(c.User...)
	case *vmessout.Config:
		return userKey(c.GetReceiver().GetUser())
	case *trojan.ServerConfig:
		return userKey(c.Users...)
	case *trojan.ClientConfig:
		return userKey(c.GetServer().GetUser())
	case *shadowsocks.ServerConfig:
		return userKey(c.Users...)
	case *shadowsocks.ClientConfig:
		return userKey(c.GetServer().GetUser())
	case *socks.ServerConfig:
		return accountsKey(c.Accounts)
	case *socks.ClientConfig:
		return userKey(c.GetServer().GetUser())
	case *http.ServerConfig:
		return accountsKey(c.Accounts)
	case *http.ClientConfig:
		return userKey(c.GetServer().GetUser())
	}
	return nil, nil
}

var errUsers = errors.New("several users and no key of the whole server: use REALITY, VLESS Encryption, Shadowsocks 2022 or WireGuard")

func userAccount(u *protocol.User) any {
	if u == nil || u.Account == nil {
		return nil
	}
	a, _ := u.Account.GetInstance()
	return a
}

// userKey returns the credential of the only user, if any.
func userKey(users ...*protocol.User) ([]byte, error) {
	if len(users) != 1 {
		if len(users) > 1 {
			return nil, errUsers
		}
		return nil, nil
	}
	switch a := userAccount(users[0]).(type) {
	case *vless.Account:
		return []byte(a.Id), nil
	case *vmess.Account:
		return []byte(a.Id), nil
	case *trojan.Account:
		return []byte(a.Password), nil
	case *shadowsocks.Account:
		return []byte(a.Password), nil
	case *hyaccount.Account:
		return []byte(a.Auth), nil
	case *socks.Account:
		return []byte(a.Username + "\x00" + a.Password), nil
	case *http.Account:
		return []byte(a.Username + "\x00" + a.Password), nil
	}
	return nil, nil
}

// accountsKey is userKey for the accounts of a SOCKS or HTTP server.
func accountsKey(accounts map[string]string) ([]byte, error) {
	if len(accounts) > 1 {
		return nil, errUsers
	}
	for user, pass := range accounts {
		return []byte(user + "\x00" + pass), nil
	}
	return nil, nil
}

// vlessEncryptionKey returns the public key of the first relay of a VLESS
// Encryption key chain, as the client has it and the server derives it.
func vlessEncryptionKey(chain string, server bool) ([]byte, error) {
	first, _, _ := strings.Cut(chain, ".")
	b, err := base64.RawURLEncoding.DecodeString(first)
	if err != nil || !server {
		return b, err
	}
	if len(b) == 32 {
		return x25519Public(b)
	}
	k, err := mlkem.NewDecapsulationKey768(b)
	if err != nil {
		return nil, err
	}
	return k.EncapsulationKey().Bytes(), nil
}

// instance drops the error of GetInstance: what fails is not what is sought.
func instance(v any, _ error) any { return v }

func x25519Public(priv []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}
