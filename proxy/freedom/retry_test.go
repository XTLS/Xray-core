package freedom

import (
	"bytes"
	"context"
	gonet "net"
	"strings"
	"testing"
	"testing/synctest"

	dns "github.com/xtls/xray-core/app/dns/types"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/dns/dnsmessage"
)

type failingDialer struct {
	err   error
	calls int
}

func (d *failingDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	d.calls++
	return nil, errors.New("failed to dial to dest").Base(d.err)
}

func TestDialRetryStopsAtNonexistentDomain(t *testing.T) {
	sysErr := func(e *gonet.DNSError) error { return &gonet.OpError{Op: "dial", Net: "tcp", Err: e} }
	for _, test := range []struct {
		name  string
		err   error
		calls int
	}{
		{"system NXDOMAIN or NODATA", sysErr(&gonet.DNSError{Err: "no such host", Name: "nx.invalid", IsNotFound: true}), 1},
		{"built-in DNS NXDOMAIN", errors.New("returning nil for domain nx.invalid").Base(dns.RCodeError(dnsmessage.RCodeNameError)), 1},
		{"system SERVFAIL", sysErr(&gonet.DNSError{Err: "server misbehaving", Name: "nx.invalid", IsTemporary: true}), 5},
		{"built-in DNS SERVFAIL", dns.RCodeError(dnsmessage.RCodeServerFailure), 5},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The fake clock skips the backoff between retries.
			synctest.Test(t, func(t *testing.T) {
				dialer := &failingDialer{err: test.err}
				h := &Handler{parent: &proxyman.Handler{Transport: dialer}}
				if err := h.Init(&Config{}, nil); err != nil {
					t.Fatal(err)
				}
				ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
					Target: net.TCPDestination(net.DomainAddress("nx.invalid"), 443),
				}})
				link := &buf.Link{Reader: buf.NewReader(bytes.NewReader(nil)), Writer: buf.Discard}
				err := h.Process(ctx, link)
				if err == nil || !strings.Contains(err.Error(), test.err.Error()) {
					t.Fatalf("Process error = %v, want one carrying %q", err, test.err)
				}
				if dialer.calls != test.calls {
					t.Errorf("dial attempts = %d, want %d", dialer.calls, test.calls)
				}
			})
		})
	}
}
