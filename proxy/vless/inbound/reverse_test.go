package inbound_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vless/reverse"
)

func TestReverseOwnership(t *testing.T) {
	s, err := core.New(&core.Config{
		App:      []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{})},
		Outbound: []*core.OutboundHandlerConfig{{Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{})}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	ctx := context.Background()
	manager := s.OutboundManager()
	config := func(tag, email, target string) (*core.InboundHandlerConfig, *vless.MemoryAccount) {
		id := uuid.New()
		account := &vless.Account{Id: id.String(), Reverse: &vless.Reverse{Tag: target}}
		user := &protocol.User{Email: email, Account: serial.ToTypedMessage(account)}
		memory, err := account.AsAccount()
		require.NoError(t, err)
		return &core.InboundHandlerConfig{
			Tag:              tag,
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{}),
			ProxySettings:    serial.ToTypedMessage(&inbound.Config{Users: []*protocol.User{user}}),
		}, memory.(*vless.MemoryAccount)
	}
	add := func(tag, email string) (*inbound.Handler, *vless.MemoryAccount) {
		cfg, account := config(tag, email, "portal")
		require.NoError(t, core.AddInboundHandler(s, cfg))
		h, err := s.Inbound.GetHandler(ctx, tag)
		require.NoError(t, err)
		return h.GetInbound().(*inbound.Handler), account
	}
	first, a := add("first", "a")
	direct := manager.GetHandler("direct")
	require.NotNil(t, direct)
	duplicate, _ := config("first", "bad", "direct")
	require.Error(t, core.AddInboundHandler(s, duplicate))
	require.Same(t, direct, manager.GetHandler("direct"))
	require.Same(t, direct, manager.GetDefaultHandler())

	portal, err := first.GetReverse(a)
	require.NoError(t, err)
	again, err := first.GetReverse(a)
	require.NoError(t, err)
	require.Same(t, portal, again)
	duplicate, _ = config("first", "bad", "portal")
	require.Error(t, core.AddInboundHandler(s, duplicate))
	require.Same(t, portal, manager.GetHandler("portal"))

	second, b := add("second", "")
	shared, err := second.GetReverse(b)
	require.NoError(t, err)
	require.Same(t, portal, shared)
	require.NoError(t, first.RemoveUser(ctx, "a"))
	require.Same(t, portal, manager.GetHandler("portal"))
	require.NoError(t, s.Inbound.RemoveHandler(ctx, "second"))
	require.Nil(t, manager.GetHandler("portal"))

	third, c := add("third", "c")
	_, err = third.GetReverse(c)
	require.NoError(t, err)
	require.NoError(t, manager.RemoveHandler(ctx, "portal"))
	replacement := reverse.NewPublicEndpoint("portal", nil)
	require.NoError(t, manager.AddHandler(ctx, replacement))
	require.NoError(t, s.Inbound.RemoveHandler(ctx, "third"))
	require.Same(t, replacement, manager.GetHandler("portal"))
}
