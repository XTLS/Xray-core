package wireguard

import (
	"context"
	"net/netip"

	"github.com/xtls/xray-core/common/protocol"
)

type PeerConfig struct {
	PublicKey    string   `json:"publicKey,omitempty"`
	PreSharedKey string   `json:"preSharedKey,omitempty"`
	Endpoint     string   `json:"endpoint,omitempty"`
	KeepAlive    string   `json:"keepAlive,omitempty"`
	AllowedIps   []string `json:"allowedIps,omitempty"`
}

type DeviceConfig struct {
	SecretKey   string           `json:"secretKey,omitempty"`
	Endpoint    []string         `json:"endpoint,omitempty"`
	Peers       []*PeerConfig    `json:"peers,omitempty"`
	Users       []*protocol.User `json:"users,omitempty"`
	Mtu         int32            `json:"mtu,omitempty"`
	Reserved    []byte           `json:"reserved,omitempty"`
	IsClient    bool             `json:"isClient,omitempty"`
	NoKernelTun bool             `json:"noKernelTun,omitempty"`
	DNS         []string         `json:"dns,omitempty"`
}

func (p *PeerConfig) AsAccount() (protocol.Account, error) {
	pub, err := ParseKey(p.PublicKey)
	if err != nil {
		return nil, err
	}

	allowedIPs := make([]netip.Prefix, 0, len(p.AllowedIps))
	for i := range p.AllowedIps {
		p, err := netip.ParsePrefix(p.AllowedIps[i])
		if err != nil {
			return nil, err
		}
		allowedIPs = append(allowedIPs, p)
	}

	return &MemoryAccount{
		Pub:          *pub,
		AllowedIPs:   allowedIPs,
		PreSharedKey: p.PreSharedKey,
		KeepAlive:    p.KeepAlive,
	}, nil
}

type MemoryAccount struct {
	Pub          [32]byte
	AllowedIPs   []netip.Prefix
	PreSharedKey string
	KeepAlive    string

	Ctx    context.Context
	Cancel context.CancelFunc
}

func (a *MemoryAccount) Equals(other protocol.Account) bool {
	if b, ok := other.(*MemoryAccount); ok {
		return a.Pub == b.Pub
	}
	return false
}
