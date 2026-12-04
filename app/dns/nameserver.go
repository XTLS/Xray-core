package dns

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/utils"
)

// Server is the interface for Name Server.
type Server interface {
	// Name of the Client.
	Name() string

	IsDisableCache() bool

	// QueryIP sends IP queries to its configured server.
	QueryIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error)
}

// Client is the interface for DNS client.
type Client struct {
	id            string
	server        Server
	skipFallback  bool
	expectedIPs   geodata.IPMatcher
	unexpectedIPs geodata.IPMatcher
	actPrior      bool
	actUnprior    bool
	tag           string
	timeoutMs     time.Duration
	finalQuery    bool
	ipOption      *dns.IPOption
	checkSystem   bool
	policyID      uint32
	// purposes restricts the client to these kinds of lookup. Zero means all.
	purposes dns.Purpose
	// hasDomains is set when the server config carries its own domain rules.
	hasDomains bool
}

// buildPurposes folds the configured purpose list into a bit mask. An empty
// list yields zero, which stands for "every purpose".
func buildPurposes(list []Purpose) (dns.Purpose, error) {
	var mask dns.Purpose
	for _, p := range list {
		switch p {
		case Purpose_ROUTING:
			mask |= dns.PurposeRouting
		case Purpose_OUTBOUND:
			mask |= dns.PurposeOutbound
		case Purpose_HIJACK:
			mask |= dns.PurposeHijack
		default:
			return 0, errors.New("unknown purpose ", p)
		}
	}
	return mask, nil
}

// servesPurpose reports whether the client may answer a lookup made for p.
// Lookups that did not state a purpose are answered by every client.
func (c *Client) servesPurpose(p dns.Purpose) bool {
	return p == dns.PurposeAny || c.purposes == 0 || c.purposes&p != 0
}

// dedicatedTo reports whether the client was configured for p specifically and
// has no domain rules narrowing it further. Such a client is selected by the
// purpose alone, ahead of domain matching and regardless of skipFallback.
func (c *Client) dedicatedTo(p dns.Purpose) bool {
	return p != dns.PurposeAny && c.purposes&p != 0 && !c.hasDomains
}

func nameServerURL(dest net.Destination) (*url.URL, error) {
	if dest.Address.Family().IsDomain() {
		return url.Parse(dest.Address.Domain())
	}
	return nil, nil
}

func isLocalNameServerURL(u *url.URL) bool {
	return u != nil && strings.EqualFold(u.String(), "localhost")
}

// NewServer creates a name server for the destination.
func NewServer(dest net.Destination, dispatcher routing.Dispatcher, fakeDNS dns.FakeDNSEngine, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (Server, error) {
	u, err := nameServerURL(dest)
	if err != nil {
		return nil, err
	}
	return newServer(dest, u, dispatcher, fakeDNS, disableCache, serveStale, serveExpiredTTL, clientIP)
}

// newServer creates a name server for the destination.
func newServer(dest net.Destination, u *url.URL, dispatcher routing.Dispatcher, fakeDNS dns.FakeDNSEngine, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (Server, error) {
	if u != nil {
		switch {
		case isLocalNameServerURL(u):
			return NewLocalNameServer(), nil
		case strings.EqualFold(u.Scheme, "https"): // DNS-over-HTTPS Remote mode
			if dispatcher == nil {
				return nil, errors.New("remote DNS server requires a dispatcher")
			}
			return NewDoHNameServer(u, dispatcher, false, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "h2c"): // DNS-over-HTTPS h2c Remote mode
			if dispatcher == nil {
				return nil, errors.New("remote DNS server requires a dispatcher")
			}
			return NewDoHNameServer(u, dispatcher, true, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "https+local"): // DNS-over-HTTPS Local mode
			return NewDoHNameServer(u, nil, false, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "h2c+local"): // DNS-over-HTTPS h2c Local mode
			return NewDoHNameServer(u, nil, true, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "quic+local"): // DNS-over-QUIC Local mode
			return NewQUICNameServer(u, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "tcp"): // DNS-over-TCP Remote mode
			if dispatcher == nil {
				return nil, errors.New("remote DNS server requires a dispatcher")
			}
			return NewTCPNameServer(u, dispatcher, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "tcp+local"): // DNS-over-TCP Local mode
			return NewTCPLocalNameServer(u, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "udp"): // UDP DNS Remote mode
			if dispatcher == nil {
				return nil, errors.New("remote DNS server requires a dispatcher")
			}
			return NewUDPNameServer(u, dispatcher, false, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "udp+local"): // UDP DNS Local mode
			return NewUDPNameServer(u, dispatcher, true, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.String(), "fakedns"):
			if fakeDNS == nil {
				return nil, errors.New("fakedns nameserver requires a FakeDNS engine")
			}
			return NewFakeDNSServer(fakeDNS), nil
		}
	}
	if dest.Network == net.Network_Unknown {
		dest.Network = net.Network_UDP
	}
	if dest.Network == net.Network_UDP { // UDP classic DNS mode
		if dispatcher == nil {
			return nil, errors.New("remote DNS server requires a dispatcher")
		}
		return NewClassicNameServer(dest, dispatcher, disableCache, serveStale, serveExpiredTTL, clientIP), nil
	}
	return nil, errors.New("No available name server could be created from ", dest)
}

// NewClient creates a DNS client managing a name server with client IP, domain rules and expected IPs.
func NewClient(
	ctx context.Context,
	dispatcher routing.Dispatcher,
	fakeDNS dns.FakeDNSEngine,
	ns *NameServer,
	clientIP net.IP,
	disableCache bool, serveStale bool, serveExpiredTTL uint32,
	tag string,
	ipOption dns.IPOption,
	updateRules func(bool),
) (*Client, error) {
	dest := ns.Address.AsDestination()
	u, err := nameServerURL(dest)
	if err != nil {
		return nil, errors.New("failed to create nameserver").Base(err)
	}
	updateRules(isLocalNameServerURL(u))

	client := &Client{id: ns.Id}
	// Create a new server for each client for now
	server, err := newServer(dest, u, dispatcher, fakeDNS, disableCache, serveStale, serveExpiredTTL, clientIP)
	if err != nil {
		return nil, errors.New("failed to create nameserver").Base(err)
	}

	// Establish expected IPs
	var expectedMatcher geodata.IPMatcher
	if len(ns.ExpectedIp) > 0 {
		expectedMatcher, err = geodata.IPReg.BuildIPMatcher(ns.ExpectedIp)
		if err != nil {
			return nil, errors.New("failed to create expected ip matcher").Base(err)
		}
	}

	// Establish unexpected IPs
	var unexpectedMatcher geodata.IPMatcher
	if len(ns.UnexpectedIp) > 0 {
		unexpectedMatcher, err = geodata.IPReg.BuildIPMatcher(ns.UnexpectedIp)
		if err != nil {
			return nil, errors.New("failed to create unexpected ip matcher").Base(err)
		}
	}

	purposes, err := buildPurposes(ns.Purpose)
	if err != nil {
		return nil, err
	}
	// A FakeIP is not a dialable address, so FakeDNS must never serve outbound lookups.
	if _, isFake := server.(*FakeDNSServer); isFake && purposes&dns.PurposeOutbound != 0 {
		return nil, errors.New("fakedns cannot serve the outbound purpose")
	}

	if len(clientIP) > 0 {
		switch ns.Address.Address.GetAddress().(type) {
		case *net.IPOrDomain_Domain:
			errors.LogInfo(ctx, "DNS: client ", ns.Address.Address.GetDomain(), " uses clientIP ", clientIP.String())
		case *net.IPOrDomain_Ip:
			errors.LogInfo(ctx, "DNS: client ", net.IP(ns.Address.Address.GetIp()), " uses clientIP ", clientIP.String())
		}
	}

	timeoutMs := 4000 * time.Millisecond
	if ns.TimeoutMs > 0 {
		timeoutMs = time.Duration(ns.TimeoutMs) * time.Millisecond
	}

	checkSystem := ns.QueryStrategy == QueryStrategy_USE_SYS

	client.server = server
	client.skipFallback = ns.SkipFallback
	client.expectedIPs = expectedMatcher
	client.unexpectedIPs = unexpectedMatcher
	client.actPrior = ns.ActPrior
	client.actUnprior = ns.ActUnprior
	client.tag = tag
	client.timeoutMs = timeoutMs
	client.finalQuery = ns.FinalQuery
	client.ipOption = &ipOption
	client.checkSystem = checkSystem
	client.policyID = ns.PolicyID
	client.purposes = purposes
	client.hasDomains = len(ns.Domain) > 0
	return client, nil
}

// Name returns the server name the client manages.
func (c *Client) Name() string {
	return c.server.Name()
}

// QueryIP sends DNS query to the name server with the client's IP.
func (c *Client) QueryIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	if c.checkSystem {
		supportIPv4, supportIPv6 := utils.CheckRoutes()
		option.IPv4Enable = option.IPv4Enable && supportIPv4
		option.IPv6Enable = option.IPv6Enable && supportIPv6
	} else {
		option.IPv4Enable = option.IPv4Enable && c.ipOption.IPv4Enable
		option.IPv6Enable = option.IPv6Enable && c.ipOption.IPv6Enable
	}

	if !option.IPv4Enable && !option.IPv6Enable {
		return nil, 0, dns.ErrEmptyResponse
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeoutMs)
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: c.tag})
	ips, ttl, err := c.server.QueryIP(ctx, domain, option)
	cancel()

	if err != nil {
		return nil, 0, err
	}

	if len(ips) == 0 {
		return nil, 0, dns.ErrEmptyResponse
	}

	if c.expectedIPs != nil && !c.actPrior {
		ips, _ = c.expectedIPs.FilterIPs(ips)
		errors.LogDebug(context.Background(), "domain ", domain, " expectedIPs ", ips, " matched at server ", c.Name())
		if len(ips) == 0 {
			return nil, 0, dns.ErrEmptyResponse
		}
	}

	if c.unexpectedIPs != nil && !c.actUnprior {
		_, ips = c.unexpectedIPs.FilterIPs(ips)
		errors.LogDebug(context.Background(), "domain ", domain, " unexpectedIPs ", ips, " matched at server ", c.Name())
		if len(ips) == 0 {
			return nil, 0, dns.ErrEmptyResponse
		}
	}

	if c.expectedIPs != nil && c.actPrior {
		ipsNew, _ := c.expectedIPs.FilterIPs(ips)
		if len(ipsNew) > 0 {
			ips = ipsNew
			errors.LogDebug(context.Background(), "domain ", domain, " priorIPs ", ips, " matched at server ", c.Name())
		}
	}

	if c.unexpectedIPs != nil && c.actUnprior {
		_, ipsNew := c.unexpectedIPs.FilterIPs(ips)
		if len(ipsNew) > 0 {
			ips = ipsNew
			errors.LogDebug(context.Background(), "domain ", domain, " unpriorIPs ", ips, " matched at server ", c.Name())
		}
	}

	return ips, ttl, nil
}

func ResolveIpOptionOverride(queryStrategy QueryStrategy, ipOption dns.IPOption) dns.IPOption {
	switch queryStrategy {
	case QueryStrategy_USE_IP:
		return ipOption
	case QueryStrategy_USE_SYS:
		return ipOption
	case QueryStrategy_USE_IP4:
		return dns.IPOption{
			IPv4Enable: ipOption.IPv4Enable,
			IPv6Enable: false,
			FakeEnable: false,
		}
	case QueryStrategy_USE_IP6:
		return dns.IPOption{
			IPv4Enable: false,
			IPv6Enable: ipOption.IPv6Enable,
			FakeEnable: false,
		}
	default:
		return ipOption
	}
}
