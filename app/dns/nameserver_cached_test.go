package dns

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/net"
)

type partialNameserver struct {
	cache *CacheController
	fail  dns.IPOption
}

func (s *partialNameserver) getCacheController() *CacheController { return s.cache }

func (s *partialNameserver) sendQuery(_ context.Context, failures chan<- error, fqdn string, option dns.IPOption) {
	reply := func(fail bool, suffix, ip string) {
		if fail {
			failures <- errors.New("upstream unavailable")
			return
		}
		s.cache.pub.Publish(fqdn+suffix, &IPRecord{
			IP: []net.IP{net.ParseIP(ip)}, Expire: time.Now().Add(time.Minute),
		})
	}
	if option.IPv4Enable {
		reply(s.fail.IPv4Enable, "4", "192.0.2.1")
	}
	if option.IPv6Enable {
		reply(s.fail.IPv6Enable, "6", "2001:db8::1")
	}
}

func TestDualStackPartialResponse(t *testing.T) {
	both := dns.IPOption{IPv4Enable: true, IPv6Enable: true}
	for _, tc := range []struct {
		name string
		fail dns.IPOption
		want string
	}{
		{"A failed", dns.IPOption{IPv4Enable: true}, "2001:db8::1"},
		{"AAAA failed", dns.IPOption{IPv6Enable: true}, "192.0.2.1"},
		{"both failed", both, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &partialNameserver{cache: NewCacheController("test", false, false, 0), fail: tc.fail}
			defer s.cache.Close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			ips, ttl, err := queryIP(ctx, s, "example.test", both)
			if tc.want == "" {
				if len(ips) != 0 || err == nil || ctx.Err() != nil {
					t.Fatalf("got %v, %v, want a lookup error before timeout", ips, err)
				}
				return
			}
			if err != nil || len(ips) != 1 || ips[0].String() != tc.want || ttl == 0 || ttl > 60 {
				t.Fatalf("got %v, TTL %d, %v, want %s and its TTL", ips, ttl, err, tc.want)
			}
		})
	}
}

func TestDualStackIncompleteCache(t *testing.T) {
	s := &partialNameserver{cache: NewCacheController("test", false, false, 0)}
	defer s.cache.Close()
	s.cache.ips["example.test."] = &record{A: &IPRecord{
		IP: []net.IP{net.ParseIP("192.0.2.2")}, Expire: time.Now().Add(time.Minute),
	}}
	ips, _, err := queryIP(t.Context(), s, "example.test", dns.IPOption{IPv4Enable: true, IPv6Enable: true})
	if err != nil || len(ips) != 2 || ips[0].String() != "192.0.2.1" || ips[1].String() != "2001:db8::1" {
		t.Fatalf("incomplete cache must trigger a fresh lookup, got %v, %v", ips, err)
	}
}
