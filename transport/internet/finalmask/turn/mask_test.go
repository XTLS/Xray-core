package turn

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func TestMaskDial(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)

	dialTCP := func(context.Context, xnet.Destination) (xnet.Conn, error) { return nil, errClosed }
	listen := func(context.Context, net.Addr) (xnet.Listener, error) { return nil, errClosed }
	baseUDP := func(_ context.Context, d xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, nil, err
		}
		return pc, &net.UDPAddr{IP: d.Address.IP(), Port: int(d.Port)}, nil
	}
	listenPacket := func(context.Context, net.Addr) (xnet.PacketConn, error) { return nil, errClosed }

	fm := finalmask.NewFinalMask(nil, []finalmask.UDPMask{cfg}, dialTCP, listen, baseUDP, listenPacket)
	conn, err := fm.DialUDP(context.Background(), dest)
	require.NoError(t, err)
	defer conn.Close()

	wrapped, ok := conn.(*xnet.PacketConnWrapper)
	require.True(t, ok)
	require.NotNil(t, wrapped.Dest)

	_, err = wrapped.Write([]byte("via mask"))
	require.NoError(t, err)
	require.NoError(t, wrapped.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 2048)
	n, err := wrapped.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "via mask", string(buf[:n]))
}
