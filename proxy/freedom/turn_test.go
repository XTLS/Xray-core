package freedom

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/pion/turn/v4"
	"github.com/stretchr/testify/require"
	xnet "github.com/xtls/xray-core/common/net"
)

func startTURNServer(t *testing.T, realm, username, password string) (string, func()) {
	t.Helper()
	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)

	server, err := turn.NewServer(turn.ServerConfig{
		Realm: realm,
		AuthHandler: func(name, realm string, srcAddr net.Addr) ([]byte, bool) {
			if name != username {
				return nil, false
			}
			return turn.GenerateAuthKey(name, realm, password), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: packetConn,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
	})
	require.NoError(t, err)

	return packetConn.LocalAddr().String(), func() {
		require.NoError(t, server.Close())
		_ = packetConn.Close()
	}
}

func startUDPEcho(t *testing.T) (*net.UDPConn, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	require.NoError(t, err)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], from)
		}
	}()
	return conn, func() { _ = conn.Close() }
}

func TestParseTurnConfig(t *testing.T) {
	cfg, err := parseTurnConfig(nil)
	require.NoError(t, err)
	require.Nil(t, cfg)

	cfg, err = parseTurnConfig(&Turn{Server: "turn.example.com", Username: "u", Password: "p", Realm: "r"})
	require.NoError(t, err)
	require.Equal(t, "turn.example.com:3478", cfg.server)
	require.Equal(t, "u", cfg.username)
	require.Equal(t, "p", cfg.password)
	require.Equal(t, "r", cfg.realm)

	cfg, err = parseTurnConfig(&Turn{Server: "turn:1.2.3.4:3479?transport=udp"})
	require.NoError(t, err)
	require.Equal(t, "1.2.3.4:3479", cfg.server)

	cfg, err = parseTurnConfig(&Turn{Server: "[::1]:3478"})
	require.NoError(t, err)
	require.Equal(t, "[::1]:3478", cfg.server)

	_, err = parseTurnConfig(&Turn{Server: "http://example.com:3478"})
	require.Error(t, err)

	_, err = parseTurnConfig(&Turn{Server: "turn:"})
	require.Error(t, err)
}

func TestTURNUDPRoundTrip(t *testing.T) {
	serverAddr, stopServer := startTURNServer(t, "xray.test", "user", "pass")
	defer stopServer()

	echo, stopEcho := startUDPEcho(t)
	defer stopEcho()

	cfg, err := parseTurnConfig(&Turn{
		Server:   serverAddr,
		Username: "user",
		Password: "pass",
		Realm:    "xray.test",
	})
	require.NoError(t, err)

	target := echo.LocalAddr().(*net.UDPAddr)
	dest := xnet.UDPDestination(xnet.IPAddress(target.IP), xnet.Port(target.Port))

	conn, err := dialTURN(context.Background(), cfg, dest)
	require.NoError(t, err)
	defer conn.Close()

	payload := []byte("hello turn relay")
	_, err = conn.Write(payload)
	require.NoError(t, err)

	buf := make([]byte, 1600)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	n, err := conn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, payload, buf[:n])

	// A second round trip reuses the same allocation.
	_, err = conn.Write(payload)
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	n, err = conn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, payload, buf[:n])
}

func TestTURNAuthFailure(t *testing.T) {
	serverAddr, stopServer := startTURNServer(t, "xray.test", "user", "pass")
	defer stopServer()

	cfg, err := parseTurnConfig(&Turn{Server: serverAddr, Username: "user", Password: "wrong", Realm: "xray.test"})
	require.NoError(t, err)

	dest := xnet.UDPDestination(xnet.IPAddress(net.ParseIP("127.0.0.1")), xnet.Port(9))
	_, err = dialTURN(context.Background(), cfg, dest)
	require.Error(t, err)
}
