package dns

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
)

// Purpose tells the DNS client what a lookup is for, so that it can pick name
// servers dedicated to that kind of lookup. It is chosen by the caller, never
// derived from the domain.
type Purpose uint8

const (
	// PurposeAny is the zero value: the caller did not say what the lookup is
	// for, and name servers are not filtered by purpose.
	PurposeAny Purpose = 0

	// PurposeRouting is a lookup made while matching routing rules.
	PurposeRouting Purpose = 1 << (iota - 1)
	// PurposeOutbound is a lookup of an address an outbound is about to dial.
	PurposeOutbound
	// PurposeHijack is a lookup answering DNS traffic captured by the DNS outbound.
	PurposeHijack
)

// String returns the name used in configuration and logs.
func (p Purpose) String() string {
	switch p {
	case PurposeRouting:
		return "routing"
	case PurposeOutbound:
		return "outbound"
	case PurposeHijack:
		return "hijack"
	default:
		return "any"
	}
}

// IPOption is an object for IP query options.
type IPOption struct {
	IPv4Enable bool
	IPv6Enable bool
	FakeEnable bool
	// Purpose is what the lookup is for. The zero value means unspecified.
	Purpose Purpose
}

// Client queries DNS information.
//
// xray:api:stable
type Client interface {
	// LookupIP returns IP address for the given domain. IPs may contain IPv4 and/or IPv6 addresses.
	LookupIP(domain string, option IPOption) ([]net.IP, uint32, error)
}

// ErrEmptyResponse indicates that DNS query succeeded but no answer was returned.
var ErrEmptyResponse = errors.New("empty response")

const DefaultTTL = 300

type RCodeError uint16

func (e RCodeError) Error() string {
	return serial.Concat("rcode: ", uint16(e))
}

func (RCodeError) IP() net.IP {
	panic("Calling IP() on a RCodeError.")
}

func (RCodeError) Domain() string {
	panic("Calling Domain() on a RCodeError.")
}

func (RCodeError) Family() net.AddressFamily {
	panic("Calling Family() on a RCodeError.")
}

func (e RCodeError) String() string {
	return e.Error()
}

var _ net.Address = (*RCodeError)(nil)

func RCodeFromError(err error) uint16 {
	if err == nil {
		return 0
	}
	cause := errors.Cause(err)
	if r, ok := cause.(RCodeError); ok {
		return uint16(r)
	}
	return 0
}
