package turn

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	pionturn "github.com/pion/turn/v5"
	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	testRealm = "xray.test"
	testUser  = "user"
	testPass  = "pass"
)

func TestParseServer(t *testing.T) {
	valid := map[string]string{
		"turn.example.com":                    "turn.example.com:3478",
		"turn.example.com:3479":               "turn.example.com:3479",
		"turn:turn.example.com:3478":          "turn.example.com:3478",
		"turn://turn.example.com":             "turn.example.com:3478",
		"turn:1.2.3.4:3478?transport=udp":     "1.2.3.4:3478",
		"turn:example.com?transport=tcp":      "turn:example.com:3478?transport=tcp",
		"turns://example.com":                 "turns:example.com:5349",
		"turns:example.com?transport=udp":     "turns:example.com:5349?transport=udp",
		"turns:example.com:443?transport=tcp": "turns:example.com:443",
		"[::1]:3478":                          "[::1]:3478",
		"2001:db8::1":                         "[2001:db8::1]:3478",
		" turn.example.com:3478 ":             "turn.example.com:3478",
	}
	for in, want := range valid {
		got, err := ParseServer(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}
	invalid := []string{
		"",
		"turn:",
		"turns:example.com?transport=invalid",
		"stun:example.com:3478",
		"turn:example.com:3478?transport=invalid",
		"http://example.com:3478",
		"turn:user:pass@example.com:3478",
		"example.com:0",
		"example.com:70000",
	}
	for _, in := range invalid {
		_, err := ParseServer(in)
		require.Error(t, err, in)
	}
}

func startServer(t *testing.T, bound *atomic.Bool) (string, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.LocalHostIP.IP()})
	require.NoError(t, err)
	var events pionturn.EventHandler
	if bound != nil {
		events.OnChannelCreated = func(_, _ net.Addr, _, _, _ string, _, _ net.Addr, _ uint16) {
			bound.Store(true)
		}
	}
	srv, err := pionturn.NewServer(pionturn.ServerConfig{
		EventHandler: events,
		Realm:        testRealm,
		AuthHandler: func(r *pionturn.RequestAttributes) (string, []byte, bool) {
			if r.Username != testUser {
				return "", nil, false
			}
			return testUser, pionturn.GenerateAuthKey(testUser, r.Realm, testPass), true
		},
		PacketConnConfigs: []pionturn.PacketConnConfig{{
			PacketConn: pc,
			RelayAddressGenerator: &pionturn.RelayAddressGeneratorStatic{
				RelayAddress: net.LocalHostIP.IP(),
				Address:      "127.0.0.1",
			},
		}},
	})
	require.NoError(t, err)
	return pc.LocalAddr().String(), func() {
		_ = srv.Close()
		_ = pc.Close()
	}
}

func startEcho(t *testing.T) (net.Destination, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.LocalHostIP.IP()})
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
	addr := conn.LocalAddr().(*net.UDPAddr)
	return net.UDPDestination(net.IPAddress(addr.IP), net.Port(addr.Port)), func() { _ = conn.Close() }
}

func newConfig(server string) *Config {
	return &Config{
		Servers: []*Server{{Server: server, Username: testUser, Password: testPass}},
		Timeout: 2000,
	}
}

func dialOne(t *testing.T, cfg *Config, dest *net.Destination) net.PacketConn {
	t.Helper()
	pc, err := cfg.WrapPacketConnClient(context.Background(), nil, dest, &internet.FinalMask{})
	require.NoError(t, err)
	return pc
}

func TestEchoRoundTrip(t *testing.T) {
	server, stop := startServer(t, nil)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	pc := dialOne(t, cfg, &dest)
	defer pc.Close()

	require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
	for i := 0; i < 3; i++ {
		_, err := pc.WriteTo([]byte("hello turn"), nil)
		require.NoError(t, err)
		buf := make([]byte, 2048)
		n, _, err := pc.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, "hello turn", string(buf[:n]))
	}
}

func TestIndependentAllocations(t *testing.T) {
	server, stop := startServer(t, nil)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	first := dialOne(t, cfg, &dest)
	defer first.Close()
	second := dialOne(t, cfg, &dest)
	defer second.Close()

	require.NotEqual(t, first.LocalAddr(), second.LocalAddr())
}

func TestChannelBind(t *testing.T) {
	var bound atomic.Bool
	server, stop := startServer(t, &bound)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	pc := dialOne(t, cfg, &dest)
	defer pc.Close()

	for i := 0; i < 6; i++ {
		_, err := pc.WriteTo([]byte("x"), nil)
		require.NoError(t, err)
		buf := make([]byte, 256)
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _, err = pc.ReadFrom(buf)
		require.NoError(t, err)
	}

	require.Eventually(t, bound.Load, 3*time.Second, 50*time.Millisecond)
}

func TestBadPassword(t *testing.T) {
	server, stop := startServer(t, nil)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := &Config{Servers: []*Server{{Server: server, Username: testUser, Password: "bad"}}, Timeout: 800}
	_, err := cfg.WrapPacketConnClient(context.Background(), nil, &dest, &internet.FinalMask{})
	require.Error(t, err)
}

func TestDeadServer(t *testing.T) {
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := &Config{Servers: []*Server{{Server: "127.0.0.1:1", Username: testUser, Password: testPass}}, Timeout: 600}
	start := time.Now()
	_, err := cfg.WrapPacketConnClient(context.Background(), nil, &dest, &internet.FinalMask{})
	require.Error(t, err)
	require.Less(t, time.Since(start), 5*time.Second)
}

func TestCloseRelease(t *testing.T) {
	server, stop := startServer(t, nil)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	pc := dialOne(t, cfg, &dest)
	require.NoError(t, pc.Close())
	select {
	case <-pc.(*conn).ctrl.serverDone:
	case <-time.After(2 * time.Second):
		t.Fatal("TURN socket was not closed")
	}
}
