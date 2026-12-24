package turn

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/pion/transport/v5/stdnet"
	pionturn "github.com/pion/turn/v5"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	maxPacketSize  = 65507 - 64 // Leave room for TURN indication headers.
	defaultTimeout = 5 * time.Second
)

type control struct {
	sock       net.PacketConn
	client     *pionturn.Client
	serverDone chan struct{}
	shutdown   func()
}

func relayFamily(ip net.IP) pionturn.RequestedAddressFamily {
	if ip.To4() == nil {
		return pionturn.RequestedAddressFamilyIPv6
	}
	return pionturn.RequestedAddressFamilyIPv4
}

func (c *Config) dialTimeout() time.Duration {
	if c.Timeout <= 0 {
		return defaultTimeout
	}
	return time.Duration(min(max(c.Timeout, 500), 30_000)) * time.Millisecond
}

func (c *Config) openControl(ctx context.Context, fm *internet.FinalMask, s endpoint, server *Server, family pionturn.RequestedAddressFamily) (*control, error) {
	sock, remote, err := s.dial(ctx, fm)
	if err != nil {
		return nil, err
	}
	if sock == nil {
		return nil, errors.New("turn: missing socket")
	}
	// Use the endpoint already resolved by FinalMask. A connected proxy
	// may not expose its peer address and ignores WriteTo's destination.
	addr := &net.UDPAddr{IP: net.IPv4zero, Port: int(s.port)}
	switch r := remote.(type) {
	case *net.UDPAddr:
		addr = r
	case *net.TCPAddr:
		addr = &net.UDPAddr{IP: r.IP, Port: r.Port, Zone: r.Zone}
	}
	clientConfig := &pionturn.ClientConfig{
		Net:                    &stdnet.Net{}, // Skip interface enumeration for an already dialed socket.
		TURNServerAddr:         addr.String(),
		Username:               server.Username,
		Password:               server.Password,
		Conn:                   sock,
		RequestedAddressFamily: family,
	}
	if c.Lifetime > 0 {
		clientConfig.Conn = &lifetimeConn{
			PacketConn: sock,
			server:     server,
			seconds:    uint32(min(max(c.Lifetime, 60), 3600)),
		}
	}
	client, err := pionturn.NewClient(clientConfig)
	if err != nil {
		_ = sock.Close()
		return nil, err
	}
	ctrl := &control{
		sock:       sock,
		client:     client,
		serverDone: make(chan struct{}),
		shutdown: sync.OnceFunc(func() {
			_ = sock.Close()
			client.Close()
		}),
	}
	go ctrl.readServer(addr)
	return ctrl, nil
}

func (c *control) watch(owner context.Context, conn io.Closer) {
	var ownerDone <-chan struct{}
	if owner != nil {
		ownerDone = owner.Done()
	}
	select {
	case <-ownerDone:
	case <-c.serverDone:
	}
	_ = conn.Close()
}

// Drive HandleInbound ourselves so EOF on a stream closes the relay
// and malformed UDP packets don't stop the receive loop.
func (c *control) readServer(server *net.UDPAddr) {
	defer close(c.serverDone)
	defer c.client.Close()
	b := make([]byte, 65535)
	for {
		n, from, err := c.sock.ReadFrom(b)
		if n > 0 {
			if from == nil || server.IP.IsUnspecified() {
				from = server
			}
			_, _ = c.client.HandleInbound(b[:n], from)
		}
		if err != nil {
			return
		}
	}
}

func (c *control) close(relay io.Closer) {
	// Bound the best-effort Refresh(0), including proxy connections which
	// don't implement write deadlines.
	timer := time.AfterFunc(time.Second, c.shutdown)
	_ = relay.Close()
	// Finish draining the Refresh response without blocking Close.
	if stream, ok := c.sock.(*streamConn); ok {
		if cw, ok := stream.Conn.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
			go func() {
				<-c.serverDone
				timer.Stop()
				c.shutdown()
			}()
			return
		}
	}
	timer.Stop()
	c.shutdown()
}
