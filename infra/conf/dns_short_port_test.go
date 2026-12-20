package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
)

func TestDNSNameServerShortPort(t *testing.T) {
	t.Setenv("XRAY_DNS_TEST_NAMESERVER", "127.0.0.1:5353")

	for _, tc := range []struct {
		name, input, ip, domain string
		port                    uint32
	}{
		{name: "IPv4 explicit default", input: `"127.0.0.1:53"`, ip: "127.0.0.1", port: 53},
		{name: "IPv4 custom port", input: `"127.0.0.1:5353"`, ip: "127.0.0.1", port: 5353},
		{name: "IPv6 custom port", input: `"[::1]:5353"`, ip: "::1", port: 5353},
		{name: "IPv4 without port", input: `"127.0.0.1"`, ip: "127.0.0.1"},
		{name: "IPv6 without port", input: `"2001:db8::53"`, ip: "2001:db8::53"},
		{name: "environment", input: `"env:XRAY_DNS_TEST_NAMESERVER"`, ip: "127.0.0.1", port: 5353},
		{name: "object", input: `{"address":"127.0.0.1","port":5353}`, ip: "127.0.0.1", port: 5353},
		{name: "system resolver", input: `"localhost"`, domain: "localhost"},
		{name: "existing URL", input: `"udp://127.0.0.1:5353"`, domain: "udp://127.0.0.1:5353"},
		{name: "HTTPS URL", input: `"https://dns.example.test:8443/dns-query"`, domain: "https://dns.example.test:8443/dns-query"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var config conf.NameServerConfig
			if err := json.Unmarshal([]byte(tc.input), &config); err != nil {
				t.Fatal(err)
			}
			server, err := config.Build()
			if err != nil {
				t.Fatal(err)
			}
			got := server.GetAddress()
			if got.GetNetwork() != net.Network_UDP || got.GetPort() != tc.port {
				t.Fatalf("endpoint network and port = %v, %d; want UDP, %d", got.GetNetwork(), got.GetPort(), tc.port)
			}
			if tc.ip != "" {
				if !net.IP(got.GetAddress().GetIp()).Equal(net.ParseIP(tc.ip)) {
					t.Fatalf("endpoint address = %v; want IP %s", got.GetAddress(), tc.ip)
				}
			} else if got.GetAddress().GetDomain() != tc.domain {
				t.Fatalf("endpoint address = %v; want domain %s", got.GetAddress(), tc.domain)
			}
		})
	}
}

func TestDNSNameServerInvalidShortPort(t *testing.T) {
	for _, input := range []string{`"127.0.0.1:"`, `"127.0.0.1:0"`, `"127.0.0.1:-1"`, `"127.0.0.1:65536"`, `"[::1]:abc"`} {
		t.Run(input, func(t *testing.T) {
			var config conf.NameServerConfig
			if err := json.Unmarshal([]byte(input), &config); err == nil {
				t.Fatal("expected an invalid DNS port error")
			}
		})
	}
}
