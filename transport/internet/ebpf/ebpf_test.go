package ebpf

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

func TestMatch(t *testing.T) {
	names := []string{"lo", "lan0", "lan1", "br-1a2b", "ens3"}
	tests := []struct {
		name     string
		patterns []string
		want     []string
		wantErr  bool
	}{
		{
			name:     "plain name",
			patterns: []string{"lan0"},
			want:     []string{"lan0"},
		},
		{
			name:     "glob",
			patterns: []string{"lan*"},
			want:     []string{"lan0", "lan1"},
		},
		{
			name:     "single char",
			patterns: []string{"ens?"},
			want:     []string{"ens3"},
		},
		{
			name:     "several",
			patterns: []string{"lan1", "br-*"},
			want:     []string{"lan1", "br-1a2b"},
		},
		{
			name:     "overlap is deduped",
			patterns: []string{"lan0", "lan*"},
			want:     []string{"lan0", "lan1"},
		},
		{
			name:     "absent name is fine (may appear later)",
			patterns: []string{"eth9"},
		},
		{
			name:     "lo only when asked",
			patterns: []string{"*"},
			want:     names,
		},
		{
			name:     "exclusion",
			patterns: []string{"lan*", "!lan1"},
			want:     []string{"lan0"},
		},
		{
			name:     "exclusion wins in any order",
			patterns: []string{"!lan1", "lan*"},
			want:     []string{"lan0"},
		},
		{
			name:     "exclusion from everything",
			patterns: []string{"*", "!lan1"},
			want:     []string{"lo", "lan0", "br-1a2b", "ens3"},
		},
		{
			name:     "exclusions alone match nothing",
			patterns: []string{"!lo"},
		},
		{
			name:     "bad pattern",
			patterns: []string{"br-["},
			wantErr:  true,
		},
		{
			name:     "bad exclusion",
			patterns: []string{"lan*", "!br-["},
			wantErr:  true,
		},
		{
			name:     "bad pattern after a good one",
			patterns: []string{"lan0", "br-["},
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, name := range names {
				t.Run(name, func(t *testing.T) {
					got, err := match(tt.patterns, name)
					if (err != nil) != tt.wantErr {
						t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
					}
					if err != nil {
						t.Log("error reads:", err)
						return
					}
					if want := slices.Contains(tt.want, name); got != want {
						t.Fatalf("match(%q) = %v, want %v", name, got, want)
					}
				})
			}
		})
	}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name    string
		edit    func(o *WatchOptions)
		wantErr bool
	}{
		{name: "valid", edit: func(*WatchOptions) {}},
		{
			name: "zero interval is the default",
			edit: func(o *WatchOptions) { o.SyncInterval = 0 },
		},
		{
			name: "udp only",
			edit: func(o *WatchOptions) {
				o.Networks = []net.Network{net.Network_UDP}
			},
		},
		{
			name:    "no patterns",
			edit:    func(o *WatchOptions) { o.Patterns = nil },
			wantErr: true,
		},
		{
			name:    "bad pattern",
			edit:    func(o *WatchOptions) { o.Patterns = []string{"br-["} },
			wantErr: true,
		},
		{
			name:    "no listen address",
			edit:    func(o *WatchOptions) { o.ListenOn = netip.AddrPort{} },
			wantErr: true,
		},
		{
			name: "port 0",
			edit: func(o *WatchOptions) {
				o.ListenOn = netip.MustParseAddrPort("0.0.0.0:0")
			},
			wantErr: true,
		},
		{
			name: "unix only",
			edit: func(o *WatchOptions) {
				o.Networks = []net.Network{net.Network_UNIX}
			},
			wantErr: true,
		},
		{
			name:    "negative interval",
			edit:    func(o *WatchOptions) { o.SyncInterval = -time.Second },
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := WatchOptions{
				Patterns: []string{"lan*"},
				ListenOn: netip.MustParseAddrPort("0.0.0.0:12345"),
				Networks: []net.Network{
					net.Network_TCP, net.Network_UDP,
				},
				SyncInterval: time.Minute,
			}
			tt.edit(&o)
			err := o.Check()
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				t.Log("error reads:", err)
			}
		})
	}
}
