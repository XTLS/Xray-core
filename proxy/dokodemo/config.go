package dokodemo

import "github.com/xtls/xray-core/common/net"

type Config struct {
	// List of networks that the Dokodemo accepts.
	AllowedNetworks []net.Network     `json:"allowedNetworks,omitempty"`
	RewriteAddress  *net.IPOrDomain   `json:"rewriteAddress,omitempty"`
	RewritePort     uint32            `json:"rewritePort,omitempty"`
	PortMap         map[string]string `json:"portMap,omitempty"`
	FollowRedirect  bool              `json:"followRedirect,omitempty"`
	UserLevel       uint32            `json:"userLevel,omitempty"`
}

// GetPredefinedAddress returns the defined address from proto config. Null if address is not valid.
func (v *Config) GetPredefinedAddress() net.Address {
	addr := v.RewriteAddress.AsAddress()
	if addr == nil {
		return nil
	}
	return addr
}
