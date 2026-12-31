package outbound_test

import (
	"context"
	"fmt"
	"io"
	gonet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	. "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestInterfaces(t *testing.T) {
	_ = outbound.Handler(new(Handler))
	var _ outbound.Manager = new(Manager)
}

func TestDialerProxySession(t *testing.T) {
	v, err := core.New(&core.Config{Outbound: []*core.OutboundHandlerConfig{{
		Tag:           "direct",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	client, server := gonet.Pipe()
	defer server.Close()
	dialed := make(chan context.Context, 1)
	h := v.Outbound.GetHandler("direct").(*Handler)
	h.Transport, err = internet.DialerFromFunc(func(ctx context.Context, _ net.Destination, _ *internet.MemoryStreamConfig) (stat.Connection, error) {
		dialed <- ctx
		return client, nil
	})(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}

	raw := new(net.TCPConn)
	in := &session.Inbound{Tag: "in", Conn: raw, CanSpliceCopy: 1}
	out := &session.Outbound{Name: "http", Target: net.TCPDestination(net.DomainAddress("example.com"), 443)}
	ctx := session.ContextWithOutbound(session.ContextWithInbound(t.Context(), in), out)
	proxyAddr := net.TCPDestination(net.LocalHostIP, 8080)
	conn, err := internet.DialSystem(ctx, proxyAddr, &internet.SocketConfig{DialerProxy: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case child := <-dialed:
		if ob := session.OutboundFromContext(child); ob == nil || ob == out || ob.Name != "freedom" || ob.Tag != "direct" || ob.Target != proxyAddr {
			t.Fatalf("unexpected dialer outbound: %+v", ob)
		}
		if ib := session.InboundFromContext(child); ib == nil || ib.Tag != in.Tag || ib.Conn != nil {
			t.Fatalf("dialer must retain inbound metadata without the raw connection: %+v", ib)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dialer proxy did not dial")
	}
	if in.Conn != raw || in.CanSpliceCopy != 1 || out.Name != "http" || out.Target.Port != 443 {
		t.Fatal("dialer proxy overwrote the parent session")
	}
	if err := server.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(server, "reply"); err != nil {
		t.Fatal(err)
	}
	server.Close()
	if reply, err := io.ReadAll(conn); err != nil || string(reply) != "reply" {
		t.Fatalf("dialer proxy reply = %q, err = %v", reply, err)
	}
}

func TestOutboundWithoutStatCounter(t *testing.T) {
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{
				System: &policy.SystemPolicy{
					Stats: &policy.SystemPolicy_Stats{
						InboundUplink: true,
					},
				},
			}),
		},
	}

	config.Outbound = []*core.OutboundHandlerConfig{{
		Tag:           "tag",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
	}}
	v, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	h := v.Outbound.GetHandler("tag").(*Handler)
	conn := h.WrapStatConn(nil)
	_, ok := conn.(*stat.CounterConnection)
	if ok {
		t.Errorf("Expected conn to not be CounterConnection")
	}
}

func TestOutboundWithStatCounter(t *testing.T) {
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{
				System: &policy.SystemPolicy{
					Stats: &policy.SystemPolicy_Stats{
						OutboundUplink:   true,
						OutboundDownlink: true,
					},
				},
			}),
		},
	}

	config.Outbound = []*core.OutboundHandlerConfig{{
		Tag:           "tag",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
	}}
	v, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	h := v.Outbound.GetHandler("tag").(*Handler)
	conn := h.WrapStatConn(nil)
	_, ok := conn.(*stat.CounterConnection)
	if !ok {
		t.Errorf("Expected conn to be CounterConnection")
	}
}

func TestTagsCache(t *testing.T) {
	test_duration := 10 * time.Second
	threads_num := 50
	delay := 10 * time.Millisecond
	tags_prefix := "node"

	tags := sync.Map{}
	counter := atomic.Uint64{}

	instance, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	ctx := context.Background()
	ohm := instance.Outbound

	var stop_add_rm atomic.Bool
	wg_add_rm := sync.WaitGroup{}
	addHandlers := func() {
		defer wg_add_rm.Done()
		for !stop_add_rm.Load() {
			time.Sleep(delay)
			idx := counter.Add(1)
			tag := fmt.Sprintf("%s%d", tags_prefix, idx)
			cfg := &core.OutboundHandlerConfig{
				Tag:           tag,
				ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
			}
			if err := core.AddOutboundHandler(instance, cfg); err == nil {
				// t.Log("add handler:", tag)
				tags.Store(tag, nil)
			} else {
				t.Error("failed to create handler:", tag)
			}
		}
	}

	rmHandlers := func() {
		defer wg_add_rm.Done()
		for !stop_add_rm.Load() {
			time.Sleep(delay)
			tags.Range(func(key interface{}, value interface{}) bool {
				if _, ok := tags.LoadAndDelete(key); ok {
					// t.Log("remove handler:", key)
					ohm.RemoveHandler(ctx, key.(string))
					return false
				}
				return true
			})
		}
	}

	selectors := []string{tags_prefix}
	wg_get := sync.WaitGroup{}
	var stop_get atomic.Bool
	getTags := func() {
		defer wg_get.Done()
		for !stop_get.Load() {
			time.Sleep(delay)
			_ = ohm.Select(selectors)
			// t.Logf("get tags: %v", tag)
		}
	}

	for i := 0; i < threads_num; i++ {
		wg_add_rm.Add(2)
		go rmHandlers()
		go addHandlers()
		wg_get.Add(1)
		go getTags()
	}

	time.Sleep(test_duration)
	stop_add_rm.Store(true)
	wg_add_rm.Wait()
	stop_get.Store(true)
	wg_get.Wait()
}
