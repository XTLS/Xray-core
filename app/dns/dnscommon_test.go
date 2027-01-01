package dns

import (
	"bytes"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/miekg/dns"
	dns_feature "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

func Test_parseResponse(t *testing.T) {
	var p [][]byte

	ans := new(dns.Msg)
	ans.Id = 0
	p = append(p, common.Must2(ans.Pack()))

	p = append(p, []byte{})

	ans = new(dns.Msg)
	ans.Id = 1
	ans.Answer = append(
		ans.Answer,
		common.Must2(dns.NewRR("google.com. IN CNAME m.test.google.com")),
		common.Must2(dns.NewRR("google.com. IN CNAME fake.google.com")),
		common.Must2(dns.NewRR("google.com. IN A 8.8.8.8")),
		common.Must2(dns.NewRR("google.com. IN A 8.8.4.4")),
	)
	p = append(p, common.Must2(ans.Pack()))

	ans = new(dns.Msg)
	ans.Id = 2
	ans.Answer = append(
		ans.Answer,
		common.Must2(dns.NewRR("google.com. IN CNAME m.test.google.com")),
		common.Must2(dns.NewRR("google.com. IN CNAME fake.google.com")),
		common.Must2(dns.NewRR("google.com. IN CNAME m.test.google.com")),
		common.Must2(dns.NewRR("google.com. IN CNAME test.google.com")),
		common.Must2(dns.NewRR("google.com. IN AAAA 2001:4860:4860::8888")),
		common.Must2(dns.NewRR("google.com. IN AAAA 2001:4860:4860::8844")),
	)
	p = append(p, common.Must2(ans.Pack()))

	tests := []struct {
		name    string
		want    *IPRecord
		wantErr bool
	}{
		{
			"empty",
			&IPRecord{0, []net.IP(nil), time.Time{}, dnsmessage.RCodeSuccess, nil},
			false,
		},
		{
			"error",
			nil,
			true,
		},
		{
			"a record",
			&IPRecord{
				1,
				[]net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("8.8.4.4")},
				time.Time{},
				dnsmessage.RCodeSuccess,
				nil,
			},
			false,
		},
		{
			"aaaa record",
			&IPRecord{2, []net.IP{net.ParseIP("2001:4860:4860::8888"), net.ParseIP("2001:4860:4860::8844")}, time.Time{}, dnsmessage.RCodeSuccess, nil},
			false,
		},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseResponse(p[i])
			if (err != nil) != tt.wantErr {
				t.Errorf("handleResponse() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if got != nil {
				// reset the time and RawHeader
				got.Expire = time.Time{}
				got.RawHeader = nil
			}
			if cmp.Diff(got, tt.want) != "" {
				t.Error(cmp.Diff(got, tt.want))
				// t.Errorf("handleResponse() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func Test_buildReqMsgs(t *testing.T) {
	stubID := func() uint16 {
		return uint16(rand.Uint32())
	}
	type args struct {
		domain  string
		option  dns_feature.IPOption
		reqOpts *dnsmessage.Resource
	}
	tests := []struct {
		name string
		args args
		want int
	}{
		{"dual stack", args{"test.com", dns_feature.IPOption{
			IPv4Enable: true,
			IPv6Enable: true,
			FakeEnable: false,
		}, nil}, 2},
		{"ipv4 only", args{"test.com", dns_feature.IPOption{
			IPv4Enable: true,
			IPv6Enable: false,
			FakeEnable: false,
		}, nil}, 1},
		{"ipv6 only", args{"test.com", dns_feature.IPOption{
			IPv4Enable: false,
			IPv6Enable: true,
			FakeEnable: false,
		}, nil}, 1},
		{"none/error", args{"test.com", dns_feature.IPOption{
			IPv4Enable: false,
			IPv6Enable: false,
			FakeEnable: false,
		}, nil}, 0},
		{"name too long", args{strings.Repeat("a", 256), dns_feature.IPOption{
			IPv4Enable: true,
			IPv6Enable: true,
			FakeEnable: false,
		}, nil}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := buildReqMsgs(tt.args.domain, tt.args.option, stubID, tt.args.reqOpts); !(len(got) == tt.want) {
				t.Errorf("buildReqMsgs() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_genEDNS0Options(t *testing.T) {
	type args struct {
		clientIP net.IP
	}
	tests := []struct {
		name string
		args args
		want *dnsmessage.Resource
	}{
		// TODO: Add test cases.
		{"ipv4", args{net.ParseIP("4.3.2.1")}, nil},
		{"ipv6", args{net.ParseIP("2001::4321")}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := genEDNS0Options(tt.args.clientIP, 0); got == nil {
				t.Errorf("genEDNS0Options() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFqdn(t *testing.T) {
	type args struct {
		domain string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{"with fqdn", args{"www.example.com."}, "www.example.com."},
		{"without fqdn", args{"www.example.com"}, "www.example.com."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Fqdn(tt.args.domain); got != tt.want {
				t.Errorf("Fqdn() = %v, want %v", got, tt.want)
			}
		})
	}
}

type dohTestTransport struct{ posts atomic.Int32 }

func (tr *dohTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	defer req.Body.Close()
	tr.posts.Add(1)

	var m dns.Msg
	common.Must(m.Unpack(common.Must2(io.ReadAll(req.Body))))
	time.Sleep(time.Second) // Virtual time advances once all lookups are blocked.
	m.Response = true
	rr := "60 IN A 192.0.2.1"
	if m.Question[0].Qtype == dns.TypeAAAA {
		rr = "30 IN AAAA 2001:db8::1"
		if m.Question[0].Name == "staggered.test." {
			time.Sleep(2 * time.Second)
			rr = "90 IN AAAA 2001:db8::1"
		}
	}
	m.Answer = []dns.RR{common.Must2(dns.NewRR(m.Question[0].Name + " " + rr))}
	body := bytes.NewReader(common.Must2(m.Pack()))
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
}

func TestDoHOverlappingLookups(t *testing.T) {
	s := NewDoHNameServer(&url.URL{Host: "dns.test"}, nil, false, false, false, 0, nil)
	synctest.Test(t, func(t *testing.T) {
		defer s.Close()
		tr := new(dohTestTransport)
		s.httpClient.Transport = tr
		a := dns_feature.IPOption{IPv4Enable: true}
		both := dns_feature.IPOption{IPv4Enable: true, IPv6Enable: true}
		lookup := func(name string, opt dns_feature.IPOption, n int, ttl uint32) {
			t.Helper()
			ips, got, err := s.QueryIP(t.Context(), name, opt)
			if err != nil || len(ips) != n || got != ttl {
				t.Errorf("%s %v: got %v, TTL %d, error %v", name, opt, ips, got, err)
			}
		}
		checkPosts := func(want int32) {
			t.Helper()
			synctest.Wait()
			if got := tr.posts.Swap(0); got != want {
				t.Errorf("sent %d POSTs, want %d", got, want)
			}
		}

		go lookup("mixed.test", a, 1, 60)
		go lookup("mixed.test", dns_feature.IPOption{IPv6Enable: true}, 1, 30)
		lookup("mixed.test", both, 2, 30)
		checkPosts(2)

		// AAAA has expired, but A still has 29 seconds left after the refresh.
		time.Sleep(30 * time.Second)
		lookup("mixed.test", both, 2, 29)
		checkPosts(1)

		lookup("partial.test", a, 1, 60)
		checkPosts(1)
		lookup("partial.test", both, 2, 30)
		checkPosts(1)

		// With caching disabled the second caller must still join the dual-stack
		// query after A completes. Its TTL ages while waiting for AAAA.
		s.cacheController.disableCache = true
		go lookup("staggered.test", both, 2, 58)
		time.Sleep(2 * time.Second)
		lookup("staggered.test", both, 2, 58)
		checkPosts(2)
	})
}
