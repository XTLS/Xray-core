package api

import (
	"context"
	"errors"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	outboundapp "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/transport"
)

type testOutbound struct {
	tag             string
	startErr        error
	started, closed bool
}

func (o *testOutbound) Tag() string                               { return o.tag }
func (o *testOutbound) Dispatch(context.Context, *transport.Link) {}
func (o *testOutbound) SenderSettings() interface{}               { return nil }
func (o *testOutbound) ProxySettings() interface{}                { return nil }
func (o *testOutbound) Start() error {
	o.started = o.startErr == nil
	return o.startErr
}

func (o *testOutbound) Close() error {
	o.closed = true
	return nil
}

func TestAPIOutboundSwap(t *testing.T) {
	ctx := context.Background()
	manager, err := outboundapp.New(ctx, &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	old := &testOutbound{tag: "direct"}
	if err := manager.AddHandler(ctx, old); err != nil || !old.started {
		t.Fatalf("start old: %v", err)
	}
	broken := &testOutbound{tag: "direct", startErr: errors.New("start failed")}
	if err := manager.ReplaceHandler(ctx, broken); !errors.Is(err, broken.startErr) {
		t.Fatalf("unexpected replacement result: %v", err)
	}
	if old.closed || manager.GetDefaultHandler() != old || manager.GetHandler("direct") != old {
		t.Fatal("failed replacement disturbed the serving outbound")
	}
	next := &testOutbound{tag: "direct"}
	if err := manager.ReplaceHandler(ctx, next); err != nil || !next.started || !old.closed {
		t.Fatalf("successful replacement did not start new and close old: %v", err)
	}
	if manager.GetDefaultHandler() != next || manager.GetHandler("direct") != next {
		t.Fatal("replacement did not update the default and tagged outbound")
	}
	if err := manager.RemoveManagedHandler(ctx, "direct"); !errors.Is(err, outboundapp.ErrDefaultHandler) {
		t.Fatalf("unexpected default removal result: %v", err)
	}
	virtual := newVirtualOutbound("api")
	if err := manager.AddHandler(ctx, virtual); err != nil {
		t.Fatal(err)
	}
	if err := manager.SetDefaultHandler("api"); !errors.Is(err, outboundapp.ErrHandlerNotFound) {
		t.Fatalf("virtual outbound selected as default: %v", err)
	}
	if err := manager.RemoveManagedHandler(ctx, "api"); !errors.Is(err, outboundapp.ErrHandlerNotFound) {
		t.Fatalf("virtual outbound removed by management API: %v", err)
	}
	badNew := &testOutbound{tag: "failed", startErr: broken.startErr}
	if err := manager.AddHandler(ctx, badNew); err == nil || manager.GetHandler("failed") != nil {
		t.Fatal("failed start published a new outbound")
	}
}
