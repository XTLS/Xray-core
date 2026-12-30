package turn

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/pion/turn/v4"
	"github.com/stretchr/testify/require"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	testRealm = "xray.test"
	testUser  = "user"
	testPass  = "pass"
)

func TestParseServer(t *testing.T) {
	valid := map[string]string{
		"turn.example.com":                "turn.example.com:3478",
		"turn.example.com:3479":           "turn.example.com:3479",
		"turn:turn.example.com:3478":      "turn.example.com:3478",
		"turn://turn.example.com":         "turn.example.com:3478",
		"turn:1.2.3.4:3478?transport=udp": "1.2.3.4:3478",
		"[::1]:3478":                      "[::1]:3478",
		"2001:db8::1":                     "[2001:db8::1]:3478",
		" turn.example.com:3478 ":         "turn.example.com:3478",
	}
	for in, want := range valid {
		got, err := ParseServer(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}
	invalid := []string{
		"",
		"turn:",
		"turns:example.com:5349",
		"stun:example.com:3478",
		"turn:example.com:3478?transport=tcp",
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

func startServer(t *testing.T, user, pass string) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	srv, err := turn.NewServer(turn.ServerConfig{
		Realm: testRealm,
		AuthHandler: func(name, realm string, _ net.Addr) ([]byte, bool) {
			if name != user {
				return nil, false
			}
			return turn.GenerateAuthKey(name, realm, pass), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: pc,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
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

func startEcho(t *testing.T) (xnet.Destination, func()) {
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
	addr := conn.LocalAddr().(*net.UDPAddr)
	return xnet.UDPDestination(xnet.IPAddress(addr.IP), xnet.Port(addr.Port)), func() { _ = conn.Close() }
}

func testDialer(server net.Addr) *internet.MaskDialer {
	return &internet.MaskDialer{
		DialUDP: func(context.Context, xnet.Destination) (xnet.PacketConn, net.Addr, error) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				return nil, nil, err
			}
			return pc, server, nil
		},
	}
}

func newConfig(server string) *Config {
	return &Config{
		Servers: []*Server{{Server: server, Username: testUser, Password: testPass}},
		Timeout: 2000,
		Idle:    1,
	}
}

func dialOne(t *testing.T, cfg *Config, dialer *internet.MaskDialer, dest *xnet.Destination) xnet.PacketConn {
	t.Helper()
	pc, err := cfg.WrapPacketConnClient(context.Background(), nil, dest, dialer)
	require.NoError(t, err)
	return pc
}

func TestEchoRoundTrip(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	pc := dialOne(t, cfg, testDialer(mustAddr(t, server)), &dest)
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

func TestSharedAllocation(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	dialer := testDialer(mustAddr(t, server))
	first := dialOne(t, cfg, dialer, &dest)
	defer first.Close()
	second := dialOne(t, cfg, dialer, &dest)
	defer second.Close()

	e := entryOf(cfg)
	e.mu.Lock()
	a := e.alloc
	e.mu.Unlock()
	require.NotNil(t, a)
	require.Equal(t, int32(2), a.refs.Load())
	require.Equal(t, first.(*conn).a, second.(*conn).a)
}

func TestChannelBind(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	dialer := testDialer(mustAddr(t, server))
	pc := dialOne(t, cfg, dialer, &dest)
	defer pc.Close()

	for i := 0; i < 6; i++ {
		_, err := pc.WriteTo([]byte("x"), nil)
		require.NoError(t, err)
		buf := make([]byte, 256)
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _, err = pc.ReadFrom(buf)
		require.NoError(t, err)
	}

	e := entryOf(cfg)
	e.mu.Lock()
	a := e.alloc
	e.mu.Unlock()
	p := a.peerFor(pc.(*conn).peer.addr)
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.ch != 0
	}, 3*time.Second, 50*time.Millisecond)
}

func TestBadPassword(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := &Config{Servers: []*Server{{Server: server, Username: testUser, Password: "bad"}}, Timeout: 800}
	_, err := cfg.WrapPacketConnClient(context.Background(), nil, &dest, testDialer(mustAddr(t, server)))
	require.Error(t, err)
}

func TestDeadServer(t *testing.T) {
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := &Config{Servers: []*Server{{Server: "127.0.0.1:1", Username: testUser, Password: testPass}}, Timeout: 600}
	start := time.Now()
	_, err := cfg.WrapPacketConnClient(context.Background(), nil, &dest, testDialer(&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1}))
	require.Error(t, err)
	require.Less(t, time.Since(start), 5*time.Second)
}

func TestIdleRelease(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	pc := dialOne(t, cfg, testDialer(mustAddr(t, server)), &dest)
	e := entryOf(cfg)
	e.mu.Lock()
	a := e.alloc
	e.mu.Unlock()
	require.NoError(t, pc.Close())
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return a.closed.Load() && e.alloc == nil
	}, 8*time.Second, 200*time.Millisecond)
}

func mustAddr(t *testing.T, s string) net.Addr {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", s)
	require.NoError(t, err)
	return addr
}
