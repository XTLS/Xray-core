package dns

import (
	"context"
	"fmt"
	"math/rand"
	"runtime"
	"testing"
	"time"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/cache"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
)

type severityLogHandler struct {
	severity log.Severity
}

func (h severityLogHandler) Handle(log.Message) {}
func (h severityLogHandler) Severity() log.Severity {
	return h.severity
}

const (
	sortBenchRecords = 1024
	sortBenchAccess  = 1024
)

func newSortClientsBenchDNS(t testing.TB) (*DNS, []string) {
	t.Helper()

	const clientCount = 8
	option := dns.IPOption{IPv4Enable: true, IPv6Enable: true}
	rules := make([]*geodata.DomainRule, 0, sortBenchRecords)
	matcherInfos := make([]*DomainMatcherInfo, 0, sortBenchRecords)
	domains := make([]string, sortBenchRecords)
	clients := make([]*Client, clientCount)

	for i := 0; i < clientCount; i++ {
		opt := option
		clients[i] = &Client{
			server:     NewLocalNameServer(),
			finalQuery: i == clientCount-1,
			ipOption:   &opt,
			timeoutMs:  time.Second,
		}
	}

	for i := 0; i < sortBenchRecords; i++ {
		domain := fmt.Sprintf("bench-%04d.sort.example", i)
		domains[i] = domain
		rules = append(rules, &geodata.DomainRule{
			Value: &geodata.DomainRule_Custom{
				Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: domain},
			},
		})
		matcherInfos = append(matcherInfos, &DomainMatcherInfo{
			clientIdx:  uint16(i % clientCount),
			domainRule: domain,
		})
	}

	matcher, err := geodata.DomainReg.BuildDomainMatcher(rules)
	if err != nil {
		t.Fatalf("BuildDomainMatcher: %v", err)
	}

	return &DNS{
		ctx:                   context.Background(),
		clients:               clients,
		domainMatcher:         matcher,
		matcherInfos:          matcherInfos,
		domainDnsClientsCache: cache.NewLru(domainDnsClientsCacheSize),
	}, domains
}

func randomAccessOrder(n, accesses int, seed int64) []int {
	r := rand.New(rand.NewSource(seed))
	order := make([]int, accesses)
	for i := range order {
		order[i] = r.Intn(n)
	}
	return order
}

func measureSortAccess(s *DNS, domains []string, order []int) time.Duration {
	start := time.Now()
	for _, idx := range order {
		_ = s.lookupDnsClients(domains[idx])
	}
	return time.Since(start)
}

func measureSortAll(s *DNS, domains []string) time.Duration {
	start := time.Now()
	for _, domain := range domains {
		_ = s.lookupDnsClients(domain)
	}
	return time.Since(start)
}

func runSortClientsCacheLatency(t *testing.T, severity log.Severity, order []int) {
	t.Helper()
	log.RegisterHandler(severityLogHandler{severity: severity})

	// Original: no cache retain (capacity 0); same 1024 sequential keys as unpopulated.
	original, domains := newSortClientsBenchDNS(t)
	original.domainDnsClientsCache = cache.NewLru(0)
	originalLatency := measureSortAll(original, domains)

	// Same DNS: 1st 1024 sequential insert = unpopulated; 2nd 1024 random = warm hits.
	warm, domainsWarm := newSortClientsBenchDNS(t)
	coldLatency := measureSortAll(warm, domainsWarm)
	if got := warm.domainDnsClientsCache.Len(); got != sortBenchRecords {
		t.Fatalf("warm cache size = %d, want %d", got, sortBenchRecords)
	}
	warmLatency := measureSortAccess(warm, domainsWarm, order)

	t.Logf("domainDnsClients latency under %s (records=%d, accesses=%d, cacheSlots=%d; unpopulated=warm 1st 1024, warm=2nd 1024)",
		severity, sortBenchRecords, sortBenchAccess, domainDnsClientsCacheSize)
	t.Logf("  original (no retain):           %v  (avg %v/op)", originalLatency, originalLatency/time.Duration(sortBenchAccess))
	t.Logf("  unpopulated (warm 1st half):    %v  (avg %v/op)", coldLatency, coldLatency/time.Duration(sortBenchAccess))
	t.Logf("  warm (2nd half):                %v  (avg %v/op)", warmLatency, warmLatency/time.Duration(sortBenchAccess))
}

func TestSortClientsCacheLatency(t *testing.T) {
	order := randomAccessOrder(sortBenchRecords, sortBenchAccess, 42)
	t.Run("Debug", func(t *testing.T) {
		runSortClientsCacheLatency(t, log.Severity_Debug, order)
	})
	t.Run("Info", func(t *testing.T) {
		runSortClientsCacheLatency(t, log.Severity_Info, order)
	})
}

func newSortClientsMemDNS(t testing.TB, slots int) (*DNS, []string) {
	t.Helper()

	const clientCount = 8
	option := dns.IPOption{IPv4Enable: true, IPv6Enable: true}
	rules := make([]*geodata.DomainRule, 0, slots)
	matcherInfos := make([]*DomainMatcherInfo, 0, slots)
	domains := make([]string, slots)
	clients := make([]*Client, clientCount)

	for i := 0; i < clientCount; i++ {
		opt := option
		clients[i] = &Client{
			server:     NewLocalNameServer(),
			finalQuery: i == clientCount-1,
			ipOption:   &opt,
			timeoutMs:  time.Second,
		}
	}

	for i := 0; i < slots; i++ {
		domain := fmt.Sprintf("mem-%05d.sort.example", i)
		domains[i] = domain
		rules = append(rules, &geodata.DomainRule{
			Value: &geodata.DomainRule_Custom{
				Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: domain},
			},
		})
		matcherInfos = append(matcherInfos, &DomainMatcherInfo{
			clientIdx:  uint16(i % clientCount),
			domainRule: domain,
		})
	}

	matcher, err := geodata.DomainReg.BuildDomainMatcher(rules)
	if err != nil {
		t.Fatalf("BuildDomainMatcher: %v", err)
	}

	return &DNS{
		ctx:                   context.Background(),
		clients:               clients,
		domainMatcher:         matcher,
		matcherInfos:          matcherInfos,
		domainDnsClientsCache: cache.NewLru(slots),
	}, domains
}

func heapInuse() uint64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapInuse
}

func TestSortClientsCacheMemory(t *testing.T) {
	log.RegisterHandler(severityLogHandler{severity: log.Severity_Info})
	slotsList := []int{512, 1024, 2048, 4096, 8192}

	t.Logf("domainDnsClients LRU memory when filled to capacity (matcher built before measurement)")
	for _, slots := range slotsList {
		s, domains := newSortClientsMemDNS(t, slots)
		s.domainDnsClientsCache = cache.NewLru(slots)
		runtime.GC()
		runtime.GC()
		before := heapInuse()
		for _, domain := range domains {
			_ = s.lookupDnsClients(domain)
		}
		if got := s.domainDnsClientsCache.Len(); got != slots {
			t.Fatalf("slots=%d: cache len=%d", slots, got)
		}
		after := heapInuse()
		delta := int64(after) - int64(before)
		runtime.KeepAlive(s)
		t.Logf("  slots=%-5d  HeapInuseΔ=%8.2f KiB  (%5.2f MiB)  ~%.0f bytes/entry",
			slots, float64(delta)/1024, float64(delta)/(1024*1024), float64(delta)/float64(slots))
	}
}
