package masque

import (
	"context"
	"errors"
	"testing"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func newTestClient(newConn func(c *Client) splithttp.XmuxConn) *Client {
	c := &Client{ctx: context.Background()}
	c.xmux = splithttp.NewXmuxManager(splithttp.XmuxConfig{
		MaxConnections: &splithttp.RangeConfig{From: 3, To: 3},
	}, func() splithttp.XmuxConn {
		return newConn(c)
	})
	return c
}

func TestGetTunnelFallsBack(t *testing.T) {
	refused := errors.New("refused")
	healthy := &tunnel{done: make(chan struct{})}
	dials := 0
	c := newTestClient(func(c *Client) splithttp.XmuxConn {
		if dials++; dials == 1 {
			return healthy
		}
		c.lastErr, c.lastErrAt = refused, time.Now()
		return failedTunnel(refused)
	})
	for i := 0; i < 5; i++ {
		if _, got, err := c.getTunnel(context.Background()); err != nil || got != healthy {
			t.Fatalf("flow %d: got %p, %v instead of the healthy tunnel", i, got, err)
		}
	}
	if dials != 2 {
		t.Errorf("dialed %d times, a failed tunnel should not be retried within %v", dials, retryInterval)
	}
}

func TestGetTunnelFailsWithoutTunnels(t *testing.T) {
	refused := errors.New("refused")
	c := newTestClient(func(c *Client) splithttp.XmuxConn {
		c.lastErr, c.lastErrAt = refused, time.Now()
		return failedTunnel(refused)
	})
	for i := 0; i < 2; i++ {
		if _, _, err := c.getTunnel(context.Background()); err != refused {
			t.Fatalf("flow %d: got %v instead of %v", i, err, refused)
		}
	}
}

type stubDialer struct {
	dial func(context.Context, net.Destination) (stat.Connection, error)
}

func (d stubDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	return d.dial(ctx, dest)
}

func (d stubDialer) DestIpAddress() net.IP { return nil }

func (d stubDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

type dummyConn struct {
	net.Conn
}

func (dummyConn) Close() error { return nil }

func TestEstablishRetriesTransientDialErrors(t *testing.T) {
	transient := errors.New("publicKey mismatch")
	attempts := 0
	c := &Client{
		parent: &proxyman.Handler{
			Transport: stubDialer{dial: func(ctx context.Context, _ net.Destination) (stat.Connection, error) {
				attempts++
				if attempts < 3 {
					return nil, transient
				}
				return dummyConn{}, nil
			}},
		},
		ctx:    context.Background(),
		server: &protocol.ServerSpec{Destination: net.TCPDestination(net.IPAddress([]byte{162, 159, 198, 54}), 443)},
	}
	_, err := c.establish(context.Background())
	if err == nil {
		t.Fatal("expected non-masque error after dummyConn dial")
	}
	if attempts != 3 {
		t.Fatalf("got %d dial attempts, want 3", attempts)
	}
}

func TestEstablishStopsOnCancel(t *testing.T) {
	clientCtx, cancel := context.WithCancel(context.Background())
	attempts := 0
	c := &Client{
		parent: &proxyman.Handler{
			Transport: stubDialer{dial: func(ctx context.Context, _ net.Destination) (stat.Connection, error) {
				attempts++
				cancel()
				return nil, context.Canceled
			}},
		},
		ctx:    clientCtx,
		server: &protocol.ServerSpec{Destination: net.TCPDestination(net.IPAddress([]byte{162, 159, 198, 54}), 443)},
	}
	if _, err := c.establish(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if attempts != 1 {
		t.Fatalf("got %d dial attempts after cancel, want 1", attempts)
	}
}
