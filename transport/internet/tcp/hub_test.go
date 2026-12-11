package tcp_test

import (
	"context"
	stdnet "net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/common/net"
	_ "github.com/xtls/xray-core/core" // Install the default transport table.
	testtcp "github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestListenStreamPassesOriginalDestinationWithTLS(t *testing.T) {
	settings := &internet.MemoryStreamConfig{
		ProtocolName:     "tcp",
		ProtocolSettings: &tcp.Config{},
		SecuritySettings: &tls.Config{},
		SocketSettings: &internet.SocketConfig{
			Tproxy:                     internet.SocketConfig_TProxy,
			ReceiveOriginalDestAddress: true,
		},
	}
	type accepted struct {
		ctx  context.Context
		conn stat.Connection
	}
	connections := make(chan accepted, 1)
	listener, err := internet.ListenStream(context.Background(), net.DomainAddress("localhost"), testtcp.PickPort(), settings, func(ctx context.Context, conn stat.Connection) {
		connections <- accepted{ctx, conn}
	})
	require.NoError(t, err)
	defer listener.Close()
	require.Equal(t, net.LocalHostIP, net.DestinationFromAddr(listener.Addr()).Address)

	client, err := stdnet.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	require.NoError(t, err)
	defer client.Close()

	select {
	case c := <-connections:
		defer c.conn.Close()
		require.IsType(t, &tls.Conn{}, c.conn)
		dest, ok := internet.OriginalDestinationFromContext(c.ctx)
		require.True(t, ok)
		require.Equal(t, net.DestinationFromAddr(listener.Addr()), dest)
	case <-time.After(2 * time.Second):
		t.Fatal("TCP connection was not dispatched")
	}
}

func TestListenStreamRejectsInvalidAddresses(t *testing.T) {
	for _, tt := range []struct {
		address net.Address
		port    net.Port
		err     string
	}{
		{net.LocalHostIP, 0, "port 0"},
		{net.DomainAddress("localhost"), 0, "port 0"},
		{net.DomainAddress("example.test"), 12345, "domain address is not allowed"},
	} {
		_, err := internet.ListenStream(context.Background(), tt.address, tt.port, nil, nil)
		require.ErrorContains(t, err, tt.err)
	}
}
