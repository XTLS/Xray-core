package conf

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vless/outbound"
	"google.golang.org/protobuf/proto"
)

type VLessInboundFallback struct {
	Name string          `json:"name"`
	Alpn string          `json:"alpn"`
	Path string          `json:"path"`
	Type string          `json:"type"`
	Dest json.RawMessage `json:"dest"`
	Xver uint64          `json:"xver"`
}

type VLessInboundConfig struct {
	Users      []json.RawMessage       `json:"users"`
	Clients    []json.RawMessage       `json:"clients"`
	Decryption string                  `json:"decryption"`
	Fallbacks  []*VLessInboundFallback `json:"fallbacks"`
	Flow       string                  `json:"flow"`
	Testseed   []uint32                `json:"testseed"`
}

// Build implements Buildable
func (c *VLessInboundConfig) Build() (proto.Message, error) {
	config := new(inbound.Config)

	if c.Clients != nil {
		c.Users = c.Clients
	}
	config.Users = make([]*protocol.User, len(c.Users))
	switch c.Flow {
	case vless.XRV, vless.XTS, "":
	default:
		return nil, errors.New(`VLESS "settings.flow" doesn't support "` + c.Flow + `" in this version`)
	}
	processClient := func(idx int) error {
		rawUser := c.Users[idx]
		user := new(protocol.User)
		if err := json.Unmarshal(rawUser, user); err != nil {
			return errors.New(`VLESS users: invalid user`).Base(err)
		}
		account := new(vless.Account)
		if err := json.Unmarshal(rawUser, account); err != nil {
			return errors.New(`VLESS users: invalid user`).Base(err)
		}

		u, err := uuid.ParseString(account.Id)
		if err != nil {
			return err
		}
		account.Id = u.String()

		switch account.Flow {
		case "":
			account.Flow = c.Flow
		case vless.XRV, vless.XTS:
		default:
			return errors.New(`VLESS users: "flow" doesn't support "` + account.Flow + `" in this version`)
		}

		if len(account.Testseed) < 4 {
			account.Testseed = c.Testseed
		}

		if account.Encryption != "" {
			return errors.New(`VLESS users: "encryption" should not be in inbound settings`)
		}

		if account.Reverse != nil {
			if account.Reverse.Tag == "" {
				return errors.New(`VLESS users: "tag" can't be empty for "reverse"`)
			}
			if account.Reverse.Sniffing != nil { // may not be reached: error json unmarshal
				return errors.New(`VLESS users: inbound's "reverse" can't have "sniffing"`)
			}
		}

		user.Account = serial.ToTypedMessage(account)
		config.Users[idx] = user
		return nil
	}

	if err := task.ParallelForN(len(c.Users), processClient); err != nil {
		return nil, err
	}

	dec, err := parseVLESSEncryption(c.Decryption, false)
	if err != nil {
		return nil, err
	}
	config.Decryption = dec.key
	config.Padding = dec.padding
	config.XorMode = dec.xorMode
	config.SecondsFrom = dec.secondsFrom
	config.SecondsTo = dec.secondsTo

	if config.Decryption != "none" && c.Fallbacks != nil {
		return nil, errors.New(`VLESS settings: "fallbacks" can not be used together with "decryption"`)
	}

	for _, fb := range c.Fallbacks {
		var i uint16
		var s string
		if err := json.Unmarshal(fb.Dest, &i); err == nil {
			s = strconv.Itoa(int(i))
		} else {
			_ = json.Unmarshal(fb.Dest, &s)
		}
		config.Fallbacks = append(config.Fallbacks, &inbound.Fallback{
			Name: fb.Name,
			Alpn: fb.Alpn,
			Path: fb.Path,
			Type: fb.Type,
			Dest: s,
			Xver: fb.Xver,
		})
	}
	for _, fb := range config.Fallbacks {
		/*
			if fb.Alpn == "h2" && fb.Path != "" {
				return nil, errors.New(`VLESS fallbacks: "alpn":"h2" doesn't support "path"`)
			}
		*/
		if fb.Path != "" && fb.Path[0] != '/' {
			return nil, errors.New(`VLESS fallbacks: "path" must be empty or start with "/"`)
		}
		if fb.Type == "" && fb.Dest != "" {
			if fb.Dest == "serve-ws-none" {
				fb.Type = "serve"
			} else if filepath.IsAbs(fb.Dest) || fb.Dest[0] == '@' {
				fb.Type = "unix"
				if strings.HasPrefix(fb.Dest, "@@") && (runtime.GOOS == "linux" || runtime.GOOS == "android") {
					fullAddr := make([]byte, len(syscall.RawSockaddrUnix{}.Path)) // may need padding to work with haproxy
					copy(fullAddr, fb.Dest[1:])
					fb.Dest = string(fullAddr)
				}
			} else {
				if _, err := strconv.Atoi(fb.Dest); err == nil {
					fb.Dest = "localhost:" + fb.Dest
				}
				if _, _, err := net.SplitHostPort(fb.Dest); err == nil {
					fb.Type = "tcp"
				}
			}
		}
		if fb.Type == "" {
			return nil, errors.New(`VLESS fallbacks: please fill in a valid value for every "dest"`)
		}
		if fb.Xver > 2 {
			return nil, errors.New(`VLESS fallbacks: invalid PROXY protocol version, "xver" only accepts 0, 1, 2`)
		}
	}

	return config, nil
}

type VLessReverseConfig struct {
	Tag      string          `json:"tag"`
	Sniffing *SniffingConfig `json:"sniffing"`
}

func (c *VLessReverseConfig) Build() (*vless.Reverse, error) {
	if c.Tag == "" {
		return nil, errors.New(`VLESS reverse: "tag" can't be empty`)
	}
	r := &vless.Reverse{
		Tag: c.Tag,
	}
	if c.Sniffing != nil {
		sc, err := c.Sniffing.Build()
		if err != nil {
			return nil, errors.New(`VLESS reverse: invalid "sniffing" config`).Base(err)
		}
		r.Sniffing = sc
	}
	return r, nil
}

type SwitchConfig struct {
	Enabled         *bool   `json:"enabled"`
	AfterBytes      *uint32 `json:"afterBytes"`
	AfterDelayMs    *uint32 `json:"afterDelayMs"`
	TimeoutMs       uint32  `json:"timeoutMs"`
	MaxPendingBytes uint32  `json:"maxPendingBytes"`
	Fallback        bool    `json:"fallback"`
}

type PluxConfig struct {
	Enabled         *bool  `json:"enabled"`
	Connections     uint32 `json:"connections"`
	DedupWindow     uint32 `json:"dedupWindow"`
	QueuePackets    uint32 `json:"queuePackets"`
	IdleTimeoutMs   uint32 `json:"idleTimeoutMs"`
	RetryIntervalMs uint32 `json:"retryIntervalMs"`
	MaxPacketBytes  uint32 `json:"maxPacketBytes"`
}

type MultiplexConfig struct {
	MaxInnerConns     int16         `json:"maxInnerConns"`
	XudpMaxInnerConns int16         `json:"xudpMaxInnerConns"`
	XudpProxyUDP443   string        `json:"xudpProxyUDP443"`
	MaxReuseTimes     int32         `json:"maxReuseTimes"`
	XudpMaxReuseTimes int32         `json:"xudpMaxReuseTimes"`
	Switch            *SwitchConfig `json:"switch"`
	Plux              *PluxConfig   `json:"plux"`
}

func (c *MultiplexConfig) Build() (*vless.Multiplex, error) {
	if c == nil {
		return nil, nil
	}
	udp443 := c.XudpProxyUDP443
	if udp443 == "" {
		udp443 = "reject"
	}
	m := &vless.Multiplex{
		MaxInnerConns:     int32(c.MaxInnerConns),
		XudpMaxInnerConns: int32(c.XudpMaxInnerConns),
		XudpProxyUDP443:   udp443,
		MaxReuseTimes:     c.MaxReuseTimes,
		XudpMaxReuseTimes: c.XudpMaxReuseTimes,
	}
	if c.Switch != nil {
		m.Switch = &vless.Switch{
			Enabled: c.Switch.Enabled, AfterBytes: c.Switch.AfterBytes,
			AfterDelayMs: c.Switch.AfterDelayMs, TimeoutMs: c.Switch.TimeoutMs,
			MaxPendingBytes: c.Switch.MaxPendingBytes, Fallback: c.Switch.Fallback,
		}
	}
	if c.Plux != nil {
		m.Plux = &vless.Plux{
			Enabled: c.Plux.Enabled, Connections: c.Plux.Connections,
			DedupWindow: c.Plux.DedupWindow, QueuePackets: c.Plux.QueuePackets,
			IdleTimeoutMs: c.Plux.IdleTimeoutMs, RetryIntervalMs: c.Plux.RetryIntervalMs,
			MaxPacketBytes: c.Plux.MaxPacketBytes,
		}
	}
	return m.NormalizeConfig()
}

type VLessOutboundConfig struct {
	Address    Address             `json:"address"`
	Port       uint16              `json:"port"`
	Level      uint32              `json:"level"`
	Email      string              `json:"email"`
	Id         string              `json:"id"`
	Flow       string              `json:"flow"`
	Seed       string              `json:"seed"`
	Encryption string              `json:"encryption"`
	Multiplex  *MultiplexConfig    `json:"multiplex"`
	Reverse    *VLessReverseConfig `json:"reverse"`
	Testpre    uint32              `json:"testpre"`
	Testseed   []uint32            `json:"testseed"`

	LegacyVnext json.RawMessage `json:"vnext"` // removed legacy nested format
}

// Build implements Buildable
func (c *VLessOutboundConfig) Build() (proto.Message, error) {
	if c.LegacyVnext != nil {
		return nil, errors.PrintRemovedFeatureError(`VLESS outbound "settings.vnext"`, `flat "settings" ("address", "port", ... directly in "settings")`)
	}
	multiplex, err := c.Multiplex.Build()
	if err != nil {
		return nil, err
	}
	config := &outbound.Config{Multiplex: multiplex}

	uid, err := uuid.ParseString(c.Id)
	if err != nil {
		return nil, err
	}

	switch c.Flow {
	case "":
	case vless.XRV, vless.XRV + "-udp443", vless.XTS, vless.XTS + "-udp443":
	default:
		return nil, errors.New(`VLESS users: "flow" doesn't support "` + c.Flow + `" in this version`)
	}

	spec := &protocol.ServerEndpoint{
		Address: c.Address.Build(),
		Port:    uint32(c.Port),
	}
	user := &protocol.User{
		Level: c.Level,
		Email: c.Email,
	}
	account := &vless.Account{
		Id:   uid.String(),
		Flow: c.Flow,
		// Seed: c.Seed,
		Encryption: c.Encryption,
		Testpre:    c.Testpre,
		Testseed:   c.Testseed,
	}
	if c.Reverse != nil {
		rvs, err := c.Reverse.Build()
		if err != nil {
			return nil, err
		}
		account.Reverse = rvs
	}

	enc, err := parseVLESSEncryption(account.Encryption, true)
	if err != nil {
		return nil, err
	}
	account.Encryption = enc.key
	account.Padding = enc.padding
	account.XorMode = enc.xorMode
	account.Seconds = enc.seconds

	user.Account = serial.ToTypedMessage(account)
	spec.User = user

	config.Vnext = spec
	return config, nil
}

type parsedVLESSEncryption struct {
	key         string
	padding     string
	xorMode     uint32
	seconds     uint32
	secondsFrom int64
	secondsTo   int64
}

func parseVLESSEncryption(raw string, isOutbound bool) (parsedVLESSEncryption, error) {
	field, scope := "decryption", "settings"
	if isOutbound {
		field, scope = "encryption", "users"
	}
	if raw == "" {
		return parsedVLESSEncryption{}, errors.New(`VLESS `, scope, `: please add/set "`, field, `":"none"`)
	}
	if raw == "none" {
		return parsedVLESSEncryption{key: "none"}, nil
	}
	s := strings.Split(raw, ".")
	if len(s) < 4 || s[0] != "mlkem768x25519plus" {
		return parsedVLESSEncryption{}, errors.New(`VLESS `, scope, `: unsupported "`, field, `": `, raw)
	}
	var out parsedVLESSEncryption
	switch s[1] {
	case "native":
	case "xorpub":
		out.xorMode = 1
	case "random":
		out.xorMode = 2
	default:
		return parsedVLESSEncryption{}, errors.New(`VLESS `, scope, `: unsupported "`, field, `" mode: `, s[1])
	}
	if isOutbound {
		switch s[2] {
		case "1rtt":
		case "0rtt":
			out.seconds = 1
		default:
			return parsedVLESSEncryption{}, errors.New(`VLESS `, scope, `: unsupported "`, field, `" rtt: `, s[2])
		}
	} else {
		t := strings.SplitN(strings.TrimSuffix(s[2], "s"), "-", 2)
		i, err := strconv.Atoi(t[0])
		if err != nil {
			return parsedVLESSEncryption{}, errors.New(`VLESS `, scope, `: invalid "`, field, `" seconds: `, s[2]).Base(err)
		}
		out.secondsFrom = int64(i)
		if len(t) == 2 {
			i, err := strconv.Atoi(t[1])
			if err != nil {
				return parsedVLESSEncryption{}, errors.New(`VLESS `, scope, `: invalid "`, field, `" seconds: `, s[2]).Base(err)
			}
			out.secondsTo = int64(i)
		}
	}
	altKeyLen := 64
	if isOutbound {
		altKeyLen = 1184
	}
	padding := 0
	for i, r := range s[3:] {
		if len(r) < 20 {
			padding += len(r) + 1
			continue
		}
		for _, r := range s[3+i:] {
			b, err := base64.RawURLEncoding.DecodeString(r)
			if err != nil || (len(b) != 32 && len(b) != altKeyLen) {
				return parsedVLESSEncryption{}, errors.New(`VLESS `, scope, `: invalid "`, field, `" key segment`)
			}
		}
		rest := raw[27+len(s[2]):]
		if padding > 0 {
			out.padding = rest[:padding-1]
			rest = rest[padding:]
		}
		out.key = rest
		return out, nil
	}
	return parsedVLESSEncryption{}, errors.New(`VLESS `, scope, `: missing "`, field, `" key segment`)
}
