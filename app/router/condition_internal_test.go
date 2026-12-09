package router

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	routing_dns "github.com/xtls/xray-core/features/routing/dns"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

type stubDNSClient struct {
	dns.Client
	calls int
}

func (s *stubDNSClient) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	s.calls++
	return []net.IP{{203, 0, 113, 99}}, 60, nil
}

// The process finder must get the address the app dialed, not the sniffed or FakeDNS domain.
func TestProcessNameMatcherUsesOriginalTarget(t *testing.T) {
	defer func(f func(string, string, uint16, string, uint16) (int, string, string, error)) { lookupProcess = f }(lookupProcess)

	sniffed := func(original, target, routeTarget net.Destination) *routing_session.Context {
		return &routing_session.Context{
			Inbound:  &session.Inbound{Source: net.TCPDestination(net.ParseAddress("10.0.0.2"), 54321)},
			Outbound: &session.Outbound{OriginalTarget: original, Target: target, RouteTarget: routeTarget},
		}
	}
	ip := net.TCPDestination(net.ParseAddress("93.184.216.34"), 443)
	fakeIP := net.TCPDestination(net.ParseAddress("198.18.0.1"), 443)
	domain := net.TCPDestination(net.DomainAddress("example.com"), 443)

	for _, tc := range []struct {
		name string
		ctx  func(dns.Client) routing.Context
		want string
	}{
		{"destOverride without routeOnly", func(dns.Client) routing.Context { return sniffed(ip, domain, net.Destination{}) }, "93.184.216.34:443"},
		{"FakeDNS with IPOnDemand", func(c dns.Client) routing.Context {
			return routing_dns.ContextWithDNSClient(sniffed(fakeIP, domain, net.Destination{}), c)
		}, "198.18.0.1:443"},
		{"routeOnly with IPIfNonMatch (#5979)", func(c dns.Client) routing.Context {
			return routing_dns.ContextWithDNSClient(sniffed(ip, ip, domain), c)
		}, "93.184.216.34:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got net.Destination
			lookupProcess = func(_, _ string, _ uint16, dstIP string, dstPort uint16) (int, string, string, error) {
				got = net.TCPDestination(net.ParseAddress(dstIP), net.Port(dstPort))
				return 10123, "10123", "", nil
			}
			dnsClient := &stubDNSClient{}
			if !NewProcessNameMatcher([]string{"10123"}).Apply(tc.ctx(dnsClient)) {
				t.Fatal("rule did not match")
			}
			if got.NetAddr() != tc.want {
				t.Errorf("process lookup got destination %s, want %s", got.NetAddr(), tc.want)
			}
			if dnsClient.calls != 0 {
				t.Errorf("process lookup resolved the domain %d times", dnsClient.calls)
			}
		})
	}
}
