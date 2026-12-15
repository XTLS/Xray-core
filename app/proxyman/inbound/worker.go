package inbound

import (
	"context"
	"sync"

	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type inboundWorker struct {
	gateway       net.Destination
	handler       *AlwaysOnInboundHandler
	listenFunc    internet.ListenFunc
	cancel        context.CancelFunc
	closeListener func() error
}

func (w *inboundWorker) Start() error {
	// Each worker owns one listener and shares its lifetime with that listener.
	workerCtx, cancel := context.WithCancel(w.handler.Ctx)
	ctx := workerCtx
	if provider, ok := w.handler.Proxy.(interface {
		ListenerContext(context.Context) context.Context
	}); ok {
		ctx = provider.ListenerContext(ctx)
	}

	var listener internet.Listener
	var err error
	if w.gateway.Network == net.Network_UDP {
		listener, err = internet.ListenUDP(ctx, w.gateway.Address, w.gateway.Port, w.handler.StreamSettings, w.handle,
			internet.UDPSessionCounters(w.handler.UplinkCounter, w.handler.DownlinkCounter))
	} else {
		handler := func(ctx context.Context, conn stat.Connection) {
			go w.handle(ctx, conn)
		}
		if sockopt := w.handler.StreamSettings.SocketSettings; w.gateway.Network != net.Network_UNIX && sockopt != nil && sockopt.ReceiveOriginalDestAddress {
			next := handler
			handler = func(ctx context.Context, conn stat.Connection) {
				next(internet.CaptureOriginalDestination(ctx, conn, sockopt), conn)
			}
		}
		listener, err = w.listenFunc(ctx, w.gateway.Address, w.gateway.Port, w.handler.StreamSettings, handler)
		if err != nil {
			if w.gateway.Network == net.Network_UNIX {
				err = errors.New("failed to listen on unix address: ", w.gateway.Address).Base(err)
			} else {
				err = errors.New("failed to listen on address: ", w.gateway.Address, ":", w.gateway.Port).Base(err)
			}
		}
	}
	if err != nil {
		cancel()
		return err
	}
	w.cancel = cancel
	closeListener := sync.OnceValue(listener.Close)
	w.closeListener = closeListener
	context.AfterFunc(workerCtx, func() { _ = closeListener() })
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
		Tag:     w.handler.Tag,
	}
	if w.gateway.Network != net.Network_UDP {
		if w.handler.UplinkCounter != nil || w.handler.DownlinkCounter != nil {
			conn = &stat.CounterConnection{
				Connection:   conn,
				ReadCounter:  w.handler.UplinkCounter,
				WriteCounter: w.handler.DownlinkCounter,
			}
		}
		inbound.Conn = conn
	}
	ctx = session.ContextWithInbound(ctx, inbound)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: w.handler.SniffingRequest})
	if err := w.handler.Proxy.Process(ctx, w.gateway.Network, conn, w.handler.dispatcher); err != nil {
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
