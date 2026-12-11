package inbound

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type inboundWorker struct {
	gateway         net.Destination
	proxy           proxy.Inbound
	stream          *internet.MemoryStreamConfig
	tag             string
	dispatcher      routing.Dispatcher
	sniffingRequest session.SniffingRequest
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter

	ctx           context.Context
	cancel        context.CancelFunc
	listener      internet.Listener
	closeListener func() error
}

func (w *inboundWorker) Start() error {
	listenerCtx, cancel := context.WithCancel(w.ctx)
	ctx := listenerCtx
	if provider, ok := w.proxy.(interface {
		ListenerContext(context.Context) context.Context
	}); ok {
		ctx = provider.ListenerContext(ctx)
	}

	var listener internet.Listener
	var err error
	if w.gateway.Network == net.Network_UDP {
		listener, err = internet.ListenPacketSessions(ctx, w.gateway.Address, w.gateway.Port, w.stream, w.handle,
			internet.PacketSessionCounters(w.uplinkCounter, w.downlinkCounter))
	} else {
		listener, err = internet.ListenStream(ctx, w.gateway.Address, w.gateway.Port, w.stream, func(ctx context.Context, conn stat.Connection) {
			go w.handle(ctx, conn)
		})
	}
	if err != nil {
		cancel()
		return err
	}
	w.cancel = cancel
	w.listener = listener
	closeListener := sync.OnceValue(listener.Close)
	w.closeListener = closeListener
	context.AfterFunc(listenerCtx, func() { _ = closeListener() })
	return nil
}

func (w *inboundWorker) Close() error {
	if w.closeListener == nil {
		return nil
	}
	w.cancel()
	return w.closeListener()
}

func (w *inboundWorker) handle(connCtx context.Context, conn stat.Connection) {
	ctx, cancel := context.WithCancel(connCtx)
	closeConn := conn.Close
	stop := context.AfterFunc(ctx, func() { _ = closeConn() })
	defer func() {
		stopped := stop()
		cancel()
		if stopped {
			_ = closeConn()
		}
	}()
	if ctx.Err() != nil {
		return
	}
	ctx = c.ContextWithID(ctx, session.NewID())

	target, _ := internet.OriginalDestinationFromContext(ctx)
	if w.gateway.Network == net.Network_TCP && target.IsValid() && w.isLoopback(target) {
		errors.LogError(ctx, "loopback connection detected")
		return
	}

	inbound := &session.Inbound{
		Source:  net.DestinationFromAddr(conn.RemoteAddr()),
		Local:   net.DestinationFromAddr(conn.LocalAddr()),
		Gateway: w.gateway,
		Tag:     w.tag,
	}
	if w.gateway.Network != net.Network_UDP {
		if w.uplinkCounter != nil || w.downlinkCounter != nil {
			conn = &stat.CounterConnection{
				Connection:   conn,
				ReadCounter:  w.uplinkCounter,
				WriteCounter: w.downlinkCounter,
			}
		}
		inbound.Conn = conn
	}
	ctx = session.ContextWithInbound(ctx, inbound)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: w.sniffingRequest})
	if err := w.proxy.Process(ctx, w.gateway.Network, conn, w.dispatcher); err != nil {
		errors.LogInfoInner(ctx, err, "connection ends")
	}
}

func (w *inboundWorker) isLoopback(target net.Destination) bool {
	if target.Port != w.gateway.Port {
		return false
	}
	address := w.gateway.Address
	if address == net.AnyIP || address == net.AnyIPv6 {
		return IsLocal(target.Address.IP())
	}
	if address.Family().IsDomain() && address.Domain() == "localhost" {
		address = net.LocalHostIP
	}
	return address == target.Address
}

func IsLocal(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.Equal(ip) {
			return true
		}
	}
	return false
}
