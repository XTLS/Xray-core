package core

import (
	"bytes"
	"context"

	"github.com/xtls/xray-core/app/routing"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	xruntime "github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet/udp"
)

// StartInstance starts a new Xray instance with given serialized config.
// Supported formats include protobuf, JSON, TOML, and YAML.
//
// xray:api:stable
func StartInstance(configFormat string, configBytes []byte) (*Instance, error) {
	config, err := LoadConfig(configFormat, bytes.NewReader(configBytes))
	if err != nil {
		return nil, err
	}
	instance, err := New(config)
	if err != nil {
		return nil, err
	}
	if err := instance.Start(); err != nil {
		return nil, err
	}
	return instance, nil
}

// Dial provides an easy way for upstream caller to create net.Conn through Xray.
// It dispatches the request to the given destination by the given Xray instance.
// Since it is under a proxy context, the LocalAddr() and RemoteAddr() in returned net.Conn
// will not show real addresses being used for communication.
//
// xray:api:stable
func Dial(ctx context.Context, v *Instance, dest net.Destination) (net.Conn, error) {
	ctx = xruntime.ContextWithInstance(ctx, v)

	dispatcher := v.Dispatcher
	if dispatcher == nil {
		return nil, errors.New("routing.Dispatcher is not registered in Xray core")
	}

	return routing.Dial(ctx, dispatcher, dest, v.Ctx), nil
}

// DialUDP provides a way to exchange UDP packets through Xray instance to remote servers.
// Since it is under a proxy context, the LocalAddr() in returned PacketConn will not show the real address.
//
// TODO: SetDeadline() / SetReadDeadline() / SetWriteDeadline() are not implemented.
//
// xray:api:beta
func DialUDP(ctx context.Context, v *Instance) (net.PacketConn, error) {
	ctx = xruntime.ContextWithInstance(ctx, v)

	dispatcher := v.Dispatcher
	if dispatcher == nil {
		return nil, errors.New("routing.Dispatcher is not registered in Xray core")
	}
	// Before the first WriteTo there is no outbound to propagate shutdown.
	ctx, cancel := xctx.ContextWithParents(ctx, v.Ctx)
	return udp.NewPacketConn(ctx, cancel, dispatcher), nil
}
