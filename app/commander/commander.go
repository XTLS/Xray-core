package commander

import (
	"context"
	"net"
	"strings"
	"sync"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/grpc"
)

// Commander is a Xray feature that provides gRPC methods to external clients.
type Commander struct {
	sync.Mutex
	server   *grpc.Server
	services []Service
	ohm      outbound.Manager
	tag      string
	listen   string
}

// New creates a Commander with the configured gRPC services.
func New(ctx context.Context, config *Config, services []Service) *Commander {
	return &Commander{
		tag:      config.Tag,
		ohm:      runtime.MustFromContext(ctx).Outbound,
		listen:   config.Listen,
		services: services,
	}
}

// Start implements common.Runnable.
func (c *Commander) Start() error {
	c.Lock()
	server := grpc.NewServer()
	c.server = server
	for _, service := range c.services {
		service.Register(server)
	}
	c.Unlock()

	listen := func(listener net.Listener) {
		if err := server.Serve(listener); err != nil {
			errors.LogErrorInner(context.Background(), err, "failed to start grpc server")
		}
	}

	if len(c.listen) > 0 {
		var addr net.Addr

		if strings.HasPrefix(c.listen, "/") || strings.HasPrefix(c.listen, "@") {
			addr = &net.UnixAddr{Name: c.listen, Net: "unix"}
		} else {
			tcpAddr, err := net.ResolveTCPAddr("tcp", c.listen)
			if err != nil {
				errors.LogErrorInner(context.Background(), err, "API server failed to parse listen address ", c.listen)
				return err
			}
			addr = tcpAddr
		}
		l, err := internet.ListenSystem(context.Background(), addr, nil)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "API server failed to listen on ", c.listen)
			return err
		}
		errors.LogInfo(context.Background(), "API server listening on ", l.Addr())
		go listen(l)
		return nil
	}

	listener := &OutboundListener{
		buffer: make(chan net.Conn, 4),
		done:   done.New(),
	}

	go listen(listener)

	if err := c.ohm.RemoveHandler(context.Background(), c.tag); err != nil {
		errors.LogInfoInner(context.Background(), err, "failed to remove existing handler")
	}

	return c.ohm.AddHandler(context.Background(), &Outbound{
		tag:      c.tag,
		listener: listener,
	})
}

// Close implements common.Closable.
func (c *Commander) Close() error {
	c.Lock()
	defer c.Unlock()

	if c.server != nil {
		c.server.Stop()
		c.server = nil
	}

	return nil
}
