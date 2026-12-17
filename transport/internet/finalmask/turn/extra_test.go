package turn

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDisableChannelBind(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	cfg.DisableChannelBind = true
	pc := dialOne(t, cfg, testDialer(mustAddr(t, server)), &dest)
	defer pc.Close()

	for i := 0; i < 6; i++ {
		_, err := pc.WriteTo([]byte("indication"), nil)
		require.NoError(t, err)
		require.NoError(t, pc.SetReadDeadline(time.Now().Add(3*time.Second)))
		buf := make([]byte, 256)
		n, _, err := pc.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, "indication", string(buf[:n]))
	}

	e := entryOf(cfg)
	e.mu.Lock()
	a := e.alloc
	e.mu.Unlock()
	p := a.peerFor(pc.(*conn).peer.addr)
	p.mu.Lock()
	ch := p.ch
	p.mu.Unlock()
	require.Zero(t, ch)
}

func TestServerFailover(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := &Config{
		Servers: []*Server{
			{Server: "127.0.0.1:1", Username: testUser, Password: testPass},
			{Server: server, Username: testUser, Password: testPass},
		},
		Timeout: 700,
		Idle:    1,
	}
	pc := dialOne(t, cfg, testDialer(mustAddr(t, server)), &dest)
	defer pc.Close()

	_, err := pc.WriteTo([]byte("failover"), nil)
	require.NoError(t, err)
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 256)
	n, _, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "failover", string(buf[:n]))
}
