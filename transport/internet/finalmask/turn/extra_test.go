package turn

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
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

func TestServerFailoverRespectsTimeout(t *testing.T) {
	for _, tc := range []struct {
		name      string
		timeoutMs int64
		maxGap    time.Duration
	}{
		{name: "500ms", timeoutMs: 500, maxGap: 800 * time.Millisecond},
		{name: "1500ms", timeoutMs: 1500, maxGap: 1900 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer silent.Close()

			server, stop := startServer(t, testUser, testPass)
			defer stop()
			dest, stopEcho := startEcho(t)
			defer stopEcho()

			cfg := &Config{
				Servers: []*Server{
					{Server: silent.LocalAddr().String(), Username: testUser, Password: testPass},
					{Server: server, Username: testUser, Password: testPass},
				},
				Timeout: tc.timeoutMs,
				Idle:    1,
			}

			var attempts []string
			var dialTimes []time.Time
			d := &internet.MaskDialer{
				DialUDP: func(ctx context.Context, dst xnet.Destination) (xnet.PacketConn, net.Addr, error) {
					target := dst.RawNetAddr()
					attempts = append(attempts, target.String())
					dialTimes = append(dialTimes, time.Now())
					return testDialer(target).DialUDP(ctx, dst)
				},
			}

			pc := dialOne(t, cfg, d, &dest)
			defer pc.Close()

			require.Equal(t, []string{silent.LocalAddr().String(), server}, attempts)
			gap := dialTimes[1].Sub(dialTimes[0])
			require.GreaterOrEqual(t, gap, time.Duration(tc.timeoutMs)*time.Millisecond, "failover should wait for the configured timeout")
			require.Less(t, gap, tc.maxGap, "failover exceeded configured timeout (%dms): got %v", tc.timeoutMs, gap)

			// Verify the first server actually received a STUN request before failover.
			require.NoError(t, silent.SetReadDeadline(time.Now().Add(time.Second)))
			_, _, err = silent.ReadFrom(make([]byte, 2048))
			require.NoError(t, err)

			// Verify the second server relays traffic properly.
			_, err = pc.WriteTo([]byte("failover-timeout"), nil)
			require.NoError(t, err)
			require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
			buf := make([]byte, 256)
			n, _, err := pc.ReadFrom(buf)
			require.NoError(t, err)
			require.Equal(t, "failover-timeout", string(buf[:n]))
		})
	}
}
