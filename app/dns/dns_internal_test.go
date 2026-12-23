package dns

import (
	"context"
	"testing"
	"time"

	feature_dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/net"
)

// fakeServer stands in for any name server that is not the system resolver.
type fakeServer struct{}

func (fakeServer) Name() string         { return "fake" }
func (fakeServer) IsDisableCache() bool { return false }
func (fakeServer) QueryIP(context.Context, string, feature_dns.IPOption) ([]net.IP, uint32, error) {
	return nil, 0, nil
}

// Callers that are about to redirect the system resolver rely on this to tell
// whether any resolution path could still reach the system resolver, so the
// mixed shape has to be reported as reachable: a domain-specific rule can
// select the system resolver even when an independent upstream also exists.
func TestMayUseSystemResolver(t *testing.T) {
	tests := []struct {
		name    string
		clients []*Client
		want    bool
	}{
		{
			name: "no clients at all",
			want: true,
		},
		{
			name:    "only the system resolver",
			clients: []*Client{{server: NewLocalNameServer()}},
			want:    true,
		},
		{
			name:    "the system resolver alongside an independent name server",
			clients: []*Client{{server: fakeServer{}}, {server: NewLocalNameServer()}},
			want:    true,
		},
		{
			name:    "only independent name servers",
			clients: []*Client{{server: fakeServer{}}},
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := &DNS{clients: tt.clients}
			if got := server.MayUseSystemResolver(); got != tt.want {
				t.Errorf("MayUseSystemResolver() = %v, want %v", got, tt.want)
			}
		})
	}
}

// contextCheckingServer returns a fixed answer only if the lookup context is
// still live, so the timeout regression can be tested without system DNS.
type contextCheckingServer struct{ fakeServer }

func (contextCheckingServer) QueryIP(ctx context.Context, _ string, _ feature_dns.IPOption) ([]net.IP, uint32, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	return []net.IP{{127, 0, 0, 1}}, feature_dns.DefaultTTL, nil
}

func TestImplicitLocalDNSClientTimeout(t *testing.T) {
	server, err := New(context.Background(), &Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if len(server.clients) != 1 {
		t.Fatalf("got %d DNS clients, want 1", len(server.clients))
	}
	client := server.clients[0]
	if _, ok := client.server.(*LocalNameServer); !ok {
		t.Fatalf("got %T, want a local name server", client.server)
	}
	if got := client.timeoutMs; got != 4*time.Second {
		t.Errorf("default timeout = %v, want 4s", got)
	}
	client.server = contextCheckingServer{}
	ips, _, err := server.LookupIP(context.Background(), "xray-test.invalid", feature_dns.IPOption{IPv4Enable: true})
	if err != nil {
		t.Fatalf("lookup through implicit local DNS client failed: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.IP{127, 0, 0, 1}) {
		t.Fatalf("got IPs %v, want [127.0.0.1]", ips)
	}
}
