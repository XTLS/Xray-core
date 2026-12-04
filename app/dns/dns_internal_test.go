package dns

import (
	"context"
	"testing"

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

func purposeIDs(clients []*Client) []string {
	ids := make([]string, 0, len(clients))
	for _, c := range clients {
		ids = append(ids, c.id)
	}
	return ids
}

func TestSortClientsPurpose(t *testing.T) {
	newClients := func() []*Client {
		return []*Client{
			{id: "out", server: fakeServer{}, skipFallback: true, purposes: feature_dns.PurposeOutbound},
			{id: "hr", server: fakeServer{}, purposes: feature_dns.PurposeHijack | feature_dns.PurposeRouting},
			{id: "any", server: fakeServer{}},
		}
	}
	tests := []struct {
		name    string
		mutate  func(*DNS)
		purpose feature_dns.Purpose
		want    []string
	}{
		{name: "outbound prefers dedicated, falls back to unscoped", purpose: feature_dns.PurposeOutbound, want: []string{"out", "any"}},
		{name: "hijack", purpose: feature_dns.PurposeHijack, want: []string{"hr", "any"}},
		{name: "routing", purpose: feature_dns.PurposeRouting, want: []string{"hr", "any"}},
		{name: "unspecified keeps old behaviour", purpose: feature_dns.PurposeAny, want: []string{"hr", "any"}},
		{
			name:    "disableFallback keeps only dedicated",
			mutate:  func(s *DNS) { s.disableFallback = true },
			purpose: feature_dns.PurposeOutbound,
			want:    []string{"out"},
		},
		{
			name:    "disableFallbackIfMatch counts dedicated as a match",
			mutate:  func(s *DNS) { s.disableFallbackIfMatch = true },
			purpose: feature_dns.PurposeOutbound,
			want:    []string{"out"},
		},
		{
			name:    "finalQuery stops the chain",
			mutate:  func(s *DNS) { s.clients[0].finalQuery = true },
			purpose: feature_dns.PurposeOutbound,
			want:    []string{"out"},
		},
		{
			name:    "scoped client with domains is not dedicated and obeys skipFallback",
			mutate:  func(s *DNS) { s.clients[0].hasDomains = true },
			purpose: feature_dns.PurposeOutbound,
			want:    []string{"any"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &DNS{ctx: context.Background(), clients: newClients()}
			if tt.mutate != nil {
				tt.mutate(s)
			}
			got := purposeIDs(s.sortClients("example.com", tt.purpose))
			if len(got) != len(tt.want) {
				t.Fatalf("sortClients() = %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("sortClients() = %v, want %v", got, tt.want)
				}
			}
		})
	}
}
