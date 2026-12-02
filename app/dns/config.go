package dns

import (
	"strconv"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/uuid"
)

type QueryStrategy int32

const (
	QueryStrategy_USE_IP  QueryStrategy = 0
	QueryStrategy_USE_IP4 QueryStrategy = 1
	QueryStrategy_USE_IP6 QueryStrategy = 2
	QueryStrategy_USE_SYS QueryStrategy = 3
)

func (x QueryStrategy) String() string {
	switch x {
	case QueryStrategy_USE_IP:
		return "USE_IP"
	case QueryStrategy_USE_IP4:
		return "USE_IP4"
	case QueryStrategy_USE_IP6:
		return "USE_IP6"
	case QueryStrategy_USE_SYS:
		return "USE_SYS"
	default:
		return strconv.Itoa(int(x))
	}
}

type NameServer struct {
	Address         *net.Endpoint         `json:"address,omitempty"`
	ClientIp        []byte                `json:"clientIp,omitempty"`
	SkipFallback    bool                  `json:"skipFallback,omitempty"`
	Domain          []*geodata.DomainRule `json:"domain,omitempty"`
	ExpectedIp      []*geodata.IPRule     `json:"expectedIp,omitempty"`
	QueryStrategy   QueryStrategy         `json:"queryStrategy,omitempty"`
	ActPrior        bool                  `json:"actPrior,omitempty"`
	Tag             string                `json:"tag,omitempty"`
	TimeoutMs       uint64                `json:"timeoutMs,omitempty"`
	DisableCache    *bool                 `json:"disableCache,omitempty"`
	ServeStale      *bool                 `json:"serveStale,omitempty"`
	ServeExpiredTTL *uint32               `json:"serveExpiredTTL,omitempty"`
	FinalQuery      bool                  `json:"finalQuery,omitempty"`
	UnexpectedIp    []*geodata.IPRule     `json:"unexpectedIp,omitempty"`
	ActUnprior      bool                  `json:"actUnprior,omitempty"`
	PolicyID        uint32                `json:"policyID,omitempty"`
	Id              string                `json:"id,omitempty"`
}

type Config struct {
	// NameServer list used by this DNS client.
	// A special value 'localhost' as a domain address can be set to use DNS on local system.
	NameServer []*NameServer `json:"nameServer,omitempty"`
	// Client IP for EDNS client subnet. Must be 4 bytes (IPv4) or 16 bytes
	// (IPv6).
	ClientIp    []byte                `json:"clientIp,omitempty"`
	StaticHosts []*Config_HostMapping `json:"staticHosts,omitempty"`
	// Tag is the inbound tag of DNS client.
	Tag string `json:"tag,omitempty"`
	// DisableCache disables DNS cache
	DisableCache           bool          `json:"disableCache,omitempty"`
	ServeStale             bool          `json:"serveStale,omitempty"`
	ServeExpiredTTL        uint32        `json:"serveExpiredTTL,omitempty"`
	QueryStrategy          QueryStrategy `json:"queryStrategy,omitempty"`
	DisableFallback        bool          `json:"disableFallback,omitempty"`
	DisableFallbackIfMatch bool          `json:"disableFallbackIfMatch,omitempty"`
	EnableParallelQuery    bool          `json:"enableParallelQuery,omitempty"`
	Script                 string        `json:"script,omitempty"`
}

type Config_HostMapping struct {
	Domain *geodata.DomainRule `json:"domain,omitempty"`
	Ip     [][]byte            `json:"ip,omitempty"`
	// ProxiedDomain indicates the mapped domain has the same IP address on this
	// domain. Xray will use this domain for IP queries.
	ProxiedDomain string `json:"proxiedDomain,omitempty"`
}

func (x *Config_HostMapping) GetDomain() *geodata.DomainRule {
	if x != nil {
		return x.Domain
	}
	return nil
}

// References:
// https://www.iana.org/assignments/special-use-domain-names/special-use-domain-names.xhtml
// https://unix.stackexchange.com/questions/92441/whats-the-difference-between-local-home-and-lan
var localTLDsAndDotlessDomainsRules = []*geodata.DomainRule{
	{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Regex, Value: "^[^.]+$"}}}, // This will only match domains without any dot
	{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Domain, Value: "local"}}},
	{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Domain, Value: "localdomain"}}},
	{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Domain, Value: "localhost"}}},
	{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Domain, Value: "lan"}}},
	{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Domain, Value: "home.arpa"}}},
	{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Domain, Value: "example"}}},
	{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Domain, Value: "invalid"}}},
	{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Domain, Value: "test"}}},
}

func toNetIP(addrs []net.Address) ([]net.IP, error) {
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		if addr.Family().IsIP() {
			ips = append(ips, addr.IP())
		} else {
			return nil, errors.New("Failed to convert address", addr, "to Net IP.")
		}
	}
	return ips, nil
}

func generateRandomTag() string {
	id := uuid.New()
	return "xray.system." + id.String()
}
