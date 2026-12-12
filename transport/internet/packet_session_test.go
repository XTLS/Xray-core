package internet

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type packetSessionCounter struct{ value atomic.Int64 }

func (c *packetSessionCounter) Value() int64          { return c.value.Load() }
func (c *packetSessionCounter) Set(value int64) int64 { return c.value.Swap(value) }
func (c *packetSessionCounter) Add(delta int64) int64 { return c.value.Add(delta) }

type acceptedPacketSession struct {
	ctx  context.Context
	conn stat.Connection
}

func acceptPacketSession(t *testing.T, accepted <-chan acceptedPacketSession) acceptedPacketSession {
	t.Helper()
	select {
	case sess := <-accepted:
		return sess
	case <-time.After(2 * time.Second):
		t.Fatal("UDP session was not dispatched")
		return acceptedPacketSession{}
	}
}

func readSessionPacket(t *testing.T, conn stat.Connection) (string, *net.Destination) {
	t.Helper()
	type result struct {
		mb  buf.MultiBuffer
		err error
	}
	reader := buf.NewReader(conn)
	results := make(chan result)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		mb, err := reader.ReadMultiBuffer()
		select {
		case results <- result{mb, err}:
		case <-ctx.Done():
			buf.ReleaseMulti(mb)
		}
	}()
	select {
	case r := <-results:
		defer buf.ReleaseMulti(r.mb)
		require.NoError(t, r.err)
		require.Len(t, r.mb, 1)
		return string(r.mb[0].Bytes()), r.mb[0].UDP
	case <-ctx.Done():
		t.Fatal("UDP session did not receive a packet")
		return "", nil
	}
}

func sendSessionPacket(t *testing.T, conn *net.UDPConn, data string) {
	t.Helper()
	n, err := conn.Write([]byte(data))
	require.NoError(t, err)
	require.Equal(t, len(data), n)
}

func TestListenPacketSessions(t *testing.T) {
	type listenerContextKey struct{}
	ctx := context.WithValue(context.Background(), listenerContextKey{}, "listener")
	accepted := make(chan acceptedPacketSession, 4)
	uplink, downlink := new(packetSessionCounter), new(packetSessionCounter)
	listener, err := ListenPacketSessions(ctx, net.LocalHostIP, 0, nil, func(ctx context.Context, conn stat.Connection) {
		accepted <- acceptedPacketSession{ctx, conn}
	}, PacketSessionCounters(uplink, downlink))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
	dial := func() *net.UDPConn {
		conn, err := net.DialUDP("udp4", nil, listener.Addr().(*net.UDPAddr))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}

	first, second := dial(), dial()
	sendSessionPacket(t, first, "first")
	a := acceptPacketSession(t, accepted)
	require.Equal(t, "listener", a.ctx.Value(listenerContextKey{}))
	require.Equal(t, first.LocalAddr().String(), a.conn.RemoteAddr().String())
	data, dest := readSessionPacket(t, a.conn)
	require.Equal(t, "first", data)
	require.Nil(t, dest)

	sendSessionPacket(t, second, "second")
	b := acceptPacketSession(t, accepted)
	require.Equal(t, second.LocalAddr().String(), b.conn.RemoteAddr().String())
	data, _ = readSessionPacket(t, b.conn)
	require.Equal(t, "second", data)

	sendSessionPacket(t, first, "again")
	data, _ = readSessionPacket(t, a.conn)
	require.Equal(t, "again", data)
	require.Empty(t, accepted)
	require.EqualValues(t, len("firstsecondagain"), uplink.Value())

	n, err := a.conn.Write([]byte("reply"))
	require.NoError(t, err)
	require.Equal(t, len("reply"), n)
	require.NoError(t, first.SetReadDeadline(time.Now().Add(2*time.Second)))
	var reply [32]byte
	n, err = first.Read(reply[:])
	require.NoError(t, err)
	require.Equal(t, "reply", string(reply[:n]))
	require.EqualValues(t, n, downlink.Value())

	require.NoError(t, a.conn.Close())
	require.ErrorIs(t, a.ctx.Err(), context.Canceled)
	// A protocol session can still receive a reply after its receive queue closes.
	_, err = a.conn.Write([]byte("late"))
	require.NoError(t, err)
	n, err = first.Read(reply[:])
	require.NoError(t, err)
	require.Equal(t, "late", string(reply[:n]))
	require.EqualValues(t, len("replylate"), downlink.Value())

	sendSessionPacket(t, first, "replacement")
	replacement := acceptPacketSession(t, accepted)
	require.NotSame(t, a.conn, replacement.conn)
	require.NoError(t, a.conn.Close())
	data, _ = readSessionPacket(t, replacement.conn)
	require.Equal(t, "replacement", data)

	blockedRead := make(chan error, 1)
	go func() {
		mb, err := buf.NewReader(b.conn).ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		blockedRead <- err
	}()
	require.NoError(t, listener.Close())
	_, err = a.conn.Write([]byte("closed"))
	require.Error(t, err)
	require.ErrorIs(t, b.ctx.Err(), context.Canceled)
	require.ErrorIs(t, replacement.ctx.Err(), context.Canceled)
	select {
	case err := <-blockedRead:
		require.ErrorIs(t, err, io.EOF)
	case <-time.After(2 * time.Second):
		t.Fatal("closing the listener did not unblock the session reader")
	}
}

func TestPacketSessionOriginalDestinationAndIdleCleanup(t *testing.T) {
	accepted := make(chan acceptedPacketSession, 2)
	listener, err := ListenPacketSessions(context.Background(), net.LocalHostIP, 0, nil, func(ctx context.Context, conn stat.Connection) {
		accepted <- acceptedPacketSession{ctx, conn}
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
	l := listener.(*packetSessionListener)

	source := net.UDPDestination(net.LocalHostIP, 50000)
	firstTarget := net.UDPDestination(net.ParseAddress("192.0.2.1"), 53)
	secondTarget := net.UDPDestination(net.ParseAddress("192.0.2.2"), 53)
	l.handlePacket(&udp.Packet{Source: source, Target: firstTarget, Payload: buf.FromBytes([]byte("a"))})
	a := acceptPacketSession(t, accepted)
	dest, ok := OriginalDestinationFromContext(a.ctx)
	require.True(t, ok)
	require.Equal(t, firstTarget, dest)
	_, target := readSessionPacket(t, a.conn)
	require.NotNil(t, target)
	require.Equal(t, firstTarget, *target)

	l.handlePacket(&udp.Packet{Source: source, Target: secondTarget, Payload: buf.FromBytes([]byte("b"))})
	_, target = readSessionPacket(t, a.conn)
	require.NotNil(t, target)
	require.Equal(t, secondTarget, *target)
	require.Empty(t, accepted)
	dest, _ = OriginalDestinationFromContext(a.ctx)
	require.Equal(t, firstTarget, dest)

	otherSource := net.UDPDestination(net.LocalHostIP, 50001)
	l.handlePacket(&udp.Packet{Source: otherSource, Payload: buf.FromBytes([]byte("c"))})
	b := acceptPacketSession(t, accepted)
	_, ok = OriginalDestinationFromContext(b.ctx)
	require.False(t, ok)
	now := time.Now()
	a.conn.(*packetConn).lastActivity.Store(now.Add(-packetSessionIdleTimeout - time.Second).UnixNano())
	l.clean(now)
	require.ErrorIs(t, a.ctx.Err(), context.Canceled)
	require.NoError(t, b.ctx.Err())
	l.mu.Lock()
	defer l.mu.Unlock()
	require.NotContains(t, l.activeConn, source)
	require.Contains(t, l.activeConn, otherSource)
}
