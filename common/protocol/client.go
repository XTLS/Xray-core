package protocol

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

func NewServerDestination(address *net.IPOrDomain, port uint32) (net.Destination, error) {
	if address == nil {
		var baddest net.Destination
		return baddest, errors.New("server address is not set")
	}
	dest := net.TCPDestination(address.AsAddress(), net.Port(port))
	return dest, nil
}

func (u *User) ToOutboundMemoryUser() *MemoryUser {
	if u != nil {
		return &MemoryUser{
			Email: u.Email,
			Level: u.Level,
		}
	}
	return nil
}
