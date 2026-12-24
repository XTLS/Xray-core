package turn

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDisableChannelBind(t *testing.T) {
	var bound atomic.Bool
	server, stop := startServer(t, &bound)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	cfg.DisableChannelBind = true
	pc := dialOne(t, cfg, &dest)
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

	require.False(t, bound.Load())
}

func TestServerFailover(t *testing.T) {
	server, stop := startServer(t, nil)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := &Config{
		Servers: []*Server{
			{Server: "127.0.0.1:1", Username: testUser, Password: testPass},
			{Server: server, Username: testUser, Password: testPass},
		},
		Timeout: 700,
	}
	pc := dialOne(t, cfg, &dest)
	defer pc.Close()

	_, err := pc.WriteTo([]byte("failover"), nil)
	require.NoError(t, err)
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 256)
	n, _, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "failover", string(buf[:n]))
}
