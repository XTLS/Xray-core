package freedom

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pion/turn/v4"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
)

// turnConfig is the parsed "turn" settings of Freedom.
type turnConfig struct {
	server   string
	username string
	password string
	realm    string
}

func parseTurnConfig(t *Turn) (*turnConfig, error) {
	if t == nil || strings.TrimSpace(t.Server) == "" {
		return nil, nil
	}
	host := strings.TrimSpace(t.Server)
	lower := strings.ToLower(host)
	switch {
	case strings.HasPrefix(lower, "turn://"):
		host = host[len("turn://"):]
	case strings.HasPrefix(lower, "stun://"):
		host = host[len("stun://"):]
	case strings.HasPrefix(lower, "turns://"):
		return nil, errors.New("turn: TURN over TLS is not supported")
	case strings.HasPrefix(lower, "turn:"):
		host = host[len("turn:"):]
	case strings.HasPrefix(lower, "stun:"):
		host = host[len("stun:"):]
	case strings.Contains(host, "://"):
		return nil, errors.New("turn: unsupported scheme in ", t.Server)
	}
	if i := strings.IndexByte(host, '?'); i >= 0 {
		host = host[:i]
	}
	if host == "" {
		return nil, errors.New("turn: empty server address")
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "3478")
	}
	return &turnConfig{
		server:   host,
		username: t.Username,
		password: t.Password,
		realm:    t.Realm,
	}, nil
}

// turnConn carries every UDP payload of one Freedom session through a single
// TURN allocation.
type turnConn struct {
	relay  net.PacketConn
	socket net.PacketConn
	client *turn.Client
	peer   net.Addr
	once   sync.Once
}

// dialTURN creates an allocation on the configured TURN server and returns it
// as the net.Conn Freedom's UDP path expects.
func dialTURN(ctx context.Context, cfg *turnConfig, destination xnet.Destination) (net.Conn, error) {
	peer, err := net.ResolveUDPAddr("udp", destination.NetAddr())
	if err != nil {
		return nil, errors.New("turn: resolve destination ", destination.NetAddr()).Base(err)
	}

	socket, err := net.ListenPacket("udp", "")
	if err != nil {
		return nil, errors.New("turn: listen local socket").Base(err)
	}

	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: cfg.server,
		TURNServerAddr: cfg.server,
		Conn:           socket,
		Username:       cfg.username,
		Password:       cfg.password,
		Realm:          cfg.realm,
	})
	if err != nil {
		socket.Close()
		return nil, errors.New("turn: new client for ", cfg.server).Base(err)
	}
	if err := client.Listen(); err != nil {
		client.Close()
		socket.Close()
		return nil, errors.New("turn: listen").Base(err)
	}

	relay, err := client.Allocate()
	if err != nil {
		client.Close()
		socket.Close()
		return nil, errors.New("turn: allocate via ", cfg.server).Base(err)
	}

	errors.LogInfo(ctx, "turn: relay ", relay.LocalAddr(), " to ", peer, " via ", cfg.server)

	return &xnet.PacketConnWrapper{
		PacketConn: &turnConn{
			relay:  relay,
			socket: socket,
			client: client,
			peer:   peer,
		},
		Dest: destination.RawNetAddr(),
	}, nil
}

func (c *turnConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.relay.ReadFrom(p)
}

func (c *turnConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	peer := c.peer
	if _, ok := addr.(*net.UDPAddr); ok {
		peer = addr
	}
	return c.relay.WriteTo(p, peer)
}

func (c *turnConn) Close() error {
	var err error
	c.once.Do(func() {
		if c.relay != nil {
			_ = c.relay.Close()
		}
		c.client.Close()
		if c.socket != nil {
			err = c.socket.Close()
		}
	})
	return err
}

func (c *turnConn) LocalAddr() net.Addr {
	return c.relay.LocalAddr()
}

func (c *turnConn) SetDeadline(t time.Time) error {
	return c.relay.SetDeadline(t)
}

func (c *turnConn) SetReadDeadline(t time.Time) error {
	return c.relay.SetReadDeadline(t)
}

func (c *turnConn) SetWriteDeadline(t time.Time) error {
	return c.relay.SetWriteDeadline(t)
}
