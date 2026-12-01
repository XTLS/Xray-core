package protocol

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

type ServerEndpoint struct {
	Address *net.IPOrDomain `json:"address,omitempty"`
	Port    uint32          `json:"port,omitempty"`
	User    *User           `json:"user,omitempty"`
}

type ServerSpec struct {
	Destination net.Destination
	User        *MemoryUser
}

func NewServerSpec(dest net.Destination, user *MemoryUser) *ServerSpec {
	return &ServerSpec{
		Destination: dest,
		User:        user,
	}
}

func NewServerSpecFromPB(spec *ServerEndpoint) (*ServerSpec, error) {
	if spec == nil || spec.Address == nil {
		return nil, errors.New("server address is not set")
	}
	dest := net.TCPDestination(spec.Address.AsAddress(), net.Port(spec.Port))
	var dUser *MemoryUser
	if spec.User != nil {
		user, err := spec.User.ToMemoryUser()
		if err != nil {
			return nil, err
		}
		dUser = user
	}
	return NewServerSpec(dest, dUser), nil
}
