package loopback

import (
	"context"
	"reflect"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

type recordingDispatcher struct {
	routing.Dispatcher
	ctx context.Context
}

func (d *recordingDispatcher) DispatchLink(ctx context.Context, _ net.Destination, _ *transport.Link) error {
	d.ctx = ctx
	return nil
}

func TestProcessDispatchSession(t *testing.T) {
	const parentTag = "upstream"
	const loopbackTag = "loopback-inbound"

	dispatcher := new(recordingDispatcher)
	sniffingRequest := session.SniffingRequest{
		Enabled:                        true,
		RouteOnly:                      true,
		OverrideDestinationForProtocol: []string{"http", "tls"},
	}
	l := &Loopback{
		inboundTag:         loopbackTag,
		sniffingRequest:    sniffingRequest,
		dispatcherInstance: dispatcher,
	}
	parent := session.WithSession(t.Context(), &session.Session{
		Inbound: &session.Inbound{Tag: parentTag},
		Outbounds: []*session.Outbound{
			{Target: net.TCPDestination(net.DomainAddress("example.com"), 443)},
		},
		Content: &session.Content{SkipDNSResolve: true},
	})

	if err := l.Process(parent, new(transport.Link), nil); err != nil {
		t.Fatalf("Process() failed: %v", err)
	}
	if dispatcher.ctx == nil {
		t.Fatal("Process() did not pass a context to DispatchLink")
	}
	got := session.FromContext(dispatcher.ctx)
	if got == nil || got.Content == nil || got.Inbound == nil {
		t.Fatalf("dispatched session is missing inbound or content: %+v", got)
	}
	if !reflect.DeepEqual(got.Content.SniffingRequest, sniffingRequest) {
		t.Errorf("dispatched SniffingRequest = %+v, want %+v", got.Content.SniffingRequest, sniffingRequest)
	}
	if !got.Content.SkipDNSResolve {
		t.Error("dispatched SkipDNSResolve = false, want true")
	}
	if got.Inbound.Tag != loopbackTag {
		t.Errorf("dispatched inbound tag = %q, want %q", got.Inbound.Tag, loopbackTag)
	}
	if got := session.FromContext(parent).Inbound.Tag; got != parentTag {
		t.Errorf("parent inbound tag = %q, want %q", got, parentTag)
	}
}
