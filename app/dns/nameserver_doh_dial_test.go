package dns_test

import (
	"context"
	"fmt"
	"net/url"
	"sync"
	"testing"
	"time"

	. "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	dns_feature "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// silentDispatcher hands out links that accept data but never answer, like an outbound
// whose path died after the connection was set up. It records whether each link was closed.
type silentDispatcher struct {
	mu     sync.Mutex
	closed []bool
}

func (*silentDispatcher) Type() interface{} { return routing.DispatcherType() }
func (*silentDispatcher) Start() error      { return nil }
func (*silentDispatcher) Close() error      { return nil }

func (d *silentDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	upR, upW := pipe.New()
	downR, _ := pipe.New()
	d.mu.Lock()
	i := len(d.closed)
	d.closed = append(d.closed, false)
	d.mu.Unlock()
	go func() {
		for {
			if _, err := upR.ReadMultiBuffer(); err != nil {
				d.mu.Lock()
				d.closed[i] = true
				d.mu.Unlock()
				return
			}
		}
	}()
	return &transport.Link{Reader: downR, Writer: upW}, nil
}

func (*silentDispatcher) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return errors.New("not used")
}

func (d *silentDispatcher) state() []bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]bool(nil), d.closed...)
}

// A connection attempt that gets no answer ends with the query that started it: the next query
// dials again instead of waiting on the dead attempt, and the dead attempt's link is closed.
func TestDOHDialEndsWithQuery(t *testing.T) {
	u, err := url.Parse("https://127.0.0.1:853/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	d := &silentDispatcher{}
	s := NewDoHNameServer(u, d, false, true, false, 0, nil)
	base := context.WithValue(context.Background(), core.XrayKey(1), &core.Instance{})
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(base, 300*time.Millisecond)
		_, _, err := s.QueryIP(ctx, fmt.Sprintf("q%d.example.com", i), dns_feature.IPOption{IPv4Enable: true})
		cancel()
		if err == nil {
			t.Fatalf("query %d: expected an error from a silent path", i)
		}
	}
	var got []bool
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if got = d.state(); len(got) == 2 && got[0] && got[1] {
			return
		}
	}
	t.Fatalf("want 2 dials, both closed after their queries ended; got %v", got)
}
