package internet

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// ConnHandler receives a connection and its context, derived from the listener context.
type ConnHandler func(ctx context.Context, conn stat.Connection)

type ListenFunc func(ctx context.Context, address net.Address, port net.Port, settings *MemoryStreamConfig, handler ConnHandler) (Listener, error)

type Listener interface {
	Close() error
	Addr() net.Addr
}

type onceCloseListener struct {
	net.Listener
	close func() error
}

func (l *onceCloseListener) Close() error { return l.close() }

// NewOnceCloseListener lets the transport and its server close the same
// listener without running the underlying Close more than once.
func NewOnceCloseListener(listener net.Listener) net.Listener {
	return &onceCloseListener{Listener: listener, close: sync.OnceValue(listener.Close)}
}

// ListenStream listens for stream connections on an IP address or Unix socket.
func ListenStream(ctx context.Context, address net.Address, port net.Port, settings *MemoryStreamConfig, handler ConnHandler) (Listener, error) {
	if settings == nil {
		s, err := ToMemoryStreamConfig(nil)
		if err != nil {
			return nil, errors.New("failed to create default stream settings").Base(err)
		}
		settings = s
	}

	unix := port == 0 && address.Family().IsDomain() && address.Domain() != "localhost"
	if !unix {
		if address.Family().IsDomain() {
			if address.Domain() != "localhost" {
				return nil, errors.New("domain address is not allowed for listening: ", address.Domain())
			}
			address = net.LocalHostIP
		}
		if port == 0 {
			return nil, errors.New("port 0 is not allowed for listening on TCP")
		}
	}

	protocol := settings.ProtocolName
	listenFunc := Transports[protocol].Listen
	if listenFunc == nil {
		return nil, errors.New(protocol, " listener not registered.")
	}
	sockopt := settings.SocketSettings
	if !unix && sockopt != nil && sockopt.ReceiveOriginalDestAddress {
		next := handler
		handler = func(ctx context.Context, conn stat.Connection) {
			next(CaptureOriginalDestination(ctx, conn, sockopt), conn)
		}
	}
	listener, err := listenFunc(ctx, address, port, settings, handler)
	if err != nil {
		if unix {
			return nil, errors.New("failed to listen on unix address: ", address).Base(err)
		}
		return nil, errors.New("failed to listen on address: ", address, ":", port).Base(err)
	}
	return listener, nil
}

// ListenSystem listens on a local address for incoming TCP connections.
//
// xray:api:beta
func ListenSystem(ctx context.Context, addr net.Addr, sockopt *SocketConfig) (net.Listener, error) {
	return effectiveListener.Listen(ctx, addr, sockopt)
}

// ListenSystemPacket listens on a local address for incoming UDP connections.
//
// xray:api:beta
func ListenSystemPacket(ctx context.Context, addr net.Addr, sockopt *SocketConfig) (net.PacketConn, error) {
	return effectiveListener.ListenPacket(ctx, addr, sockopt)
}
