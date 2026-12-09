package grpc

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

type dialerConf struct {
	net.Destination
	*internet.MemoryStreamConfig
}

type clientCache struct {
	mu      sync.Mutex
	clients map[dialerConf]*grpc.ClientConn
	closed  bool
}

// Preserve connection reuse for callers of Dial without an Xray instance.
var standaloneClients clientCache

func getGrpcClient(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (*grpc.ClientConn, error) {
	cache, err := core.GetOrCreateInstanceResource(ctx, func() *clientCache { return new(clientCache) })
	if err != nil {
		return nil, err
	}
	if cache == nil {
		cache = &standaloneClients
	}
	return cache.get(ctx, dest, streamSettings)
}

func (c *clientCache) get(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (*grpc.ClientConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, errors.New("gRPC client cache is closed")
	}
	key := dialerConf{dest, streamSettings}
	if conn := c.clients[key]; conn != nil && conn.GetState() != connectivity.Shutdown {
		return conn, nil
	}
	conn, err := newGrpcClient(ctx, dest, streamSettings)
	if err != nil {
		return nil, err
	}
	if c.clients == nil {
		c.clients = make(map[dialerConf]*grpc.ClientConn)
	}
	c.clients[key] = conn
	return conn, nil
}

func (c *clientCache) Close() error {
	c.mu.Lock()
	clients := c.clients
	c.clients = nil
	c.closed = true
	c.mu.Unlock()

	var errs []error
	for _, conn := range clients {
		if err := conn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Combine(errs...)
}
