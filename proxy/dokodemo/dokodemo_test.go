package dokodemo

import (
	"context"
	stdnet "net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type syntheticPortPacketConn struct {
	net.PacketConn
}

func (syntheticPortPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: stdnet.IPv4zero}
}

type packetDispatcher struct {
	routing.Dispatcher
	dispatchLink func(context.Context, net.Destination, *buf.Link) error
}

func (d packetDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *buf.Link) error {
	return d.dispatchLink(ctx, dest, link)
}

func TestUDPConfiguredPort(t *testing.T) {
	const configuredPort net.Port = 12345
	for _, test := range []struct {
		name           string
		configuredPort net.Port
		syntheticPort  bool
		rewritePort    uint32
		mapPort        bool
		wantPort       net.Port
	}{
		{name: "inherit configured port", configuredPort: configuredPort, syntheticPort: true, wantPort: configuredPort},
		{name: "map configured port", configuredPort: configuredPort, syntheticPort: true, rewritePort: 9000, mapPort: true, wantPort: 8080},
		{name: "explicit rewrite port", configuredPort: configuredPort, syntheticPort: true, rewritePort: 9000, wantPort: 9000},
		{name: "prefer configured over different bound port", configuredPort: configuredPort, wantPort: configuredPort},
		{name: "inherit assigned port"},
		{name: "map assigned port", mapPort: true, rewritePort: 9000, wantPort: 8080},
	} {
		t.Run(test.name, func(t *testing.T) {
			socket, err := stdnet.ListenUDP("udp4", &net.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			defer socket.Close()

			socketAddr := socket.LocalAddr().(*net.UDPAddr)
			wantLocalPort := net.Port(socketAddr.Port)
			var packetConn net.PacketConn = socket
			if test.syntheticPort {
				packetConn = syntheticPortPacketConn{socket}
				wantLocalPort = 0
			}
			stream := &internet.MemoryStreamConfig{
				FinalMask: finalmask.NewFinalMask(nil, nil, nil, nil, nil, func(context.Context, net.Addr) (net.PacketConn, error) {
					return packetConn, nil
				}),
			}
			var portMap map[string]string
			if test.mapPort {
				key := test.configuredPort
				if key == 0 {
					key = net.Port(socketAddr.Port)
				}
				portMap = map[string]string{key.String(): "127.0.0.1:8080"}
			}
			door := new(DokodemoDoor)
			require.NoError(t, door.Init(&Config{
				RewriteAddress:  net.NewIPOrDomain(net.LocalHostIP),
				RewritePort:     test.rewritePort,
				PortMap:         portMap,
				AllowedNetworks: []net.Network{net.Network_UDP},
			}, new(policy.Instance), 0))

			type dispatchResult struct {
				localPort net.Port
				dest      net.Destination
				payload   string
				err       error
			}
			results := make(chan dispatchResult, 1)
			listener, err := internet.ListenPacketSessions(context.Background(), net.LocalHostIP, test.configuredPort, stream, func(ctx context.Context, conn stat.Connection) {
				defer conn.Close()
				ctx = session.ContextWithInbound(ctx, &session.Inbound{
					Gateway: net.UDPDestination(net.LocalHostIP, test.configuredPort),
					Local:   net.DestinationFromAddr(conn.LocalAddr()),
					Source:  net.DestinationFromAddr(conn.RemoteAddr()),
				})
				var result dispatchResult
				dispatcher := packetDispatcher{dispatchLink: func(ctx context.Context, dest net.Destination, link *buf.Link) error {
					mb, err := link.Reader.ReadMultiBuffer()
					defer buf.ReleaseMulti(mb)
					result = dispatchResult{localPort: session.InboundFromContext(ctx).Local.Port, dest: dest, payload: mb.String()}
					return err
				}}
				result.err = door.Process(ctx, net.Network_UDP, conn, dispatcher)
				results <- result
			})
			require.NoError(t, err)
			defer listener.Close()

			client, err := stdnet.DialUDP("udp4", nil, socketAddr)
			require.NoError(t, err)
			defer client.Close()
			_, err = client.Write([]byte("packet"))
			require.NoError(t, err)

			wantPort := test.wantPort
			if wantPort == 0 {
				wantPort = net.Port(socketAddr.Port)
			}
			select {
			case result := <-results:
				require.NoError(t, result.err)
				require.Equal(t, wantLocalPort, result.localPort)
				require.Equal(t, net.UDPDestination(net.LocalHostIP, wantPort), result.dest)
				require.Equal(t, "packet", result.payload)
			case <-time.After(2 * time.Second):
				t.Fatal("UDP packet was not dispatched")
			}
		})
	}
}
