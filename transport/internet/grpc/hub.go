package grpc

import (
	"bufio"
	"context"
	gotls "crypto/tls"
	"net/http"
	"time"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/common/crypto"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/pipe"
	http_proto "github.com/xtls/xray-core/common/protocol/http"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type Listener struct {
	ctx                  context.Context
	handler              internet.ConnHandler
	listener             net.Listener
	server               http.Server
	trustedXForwardedFor []string
	tun                  string
	tunMulti             string
}

func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.RequestURI != l.tun && r.RequestURI != l.tunMulti {
		errors.LogInfo(l.ctx, "unknown gRPC path ", r.RequestURI, " from ", r.RemoteAddr)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("X-Padding", utils.H2Base62Pad(crypto.RandBetween(100, 1000)))
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()

	ctx, cancel := xctx.ContextWithParents(l.ctx, r.Context())
	defer cancel()
	pipeReader, pipeWriter := pipe.New(pipe.WithSizeLimit(64 << 10))
	context.AfterFunc(ctx, pipeReader.Interrupt)

	remoteAddr, err := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	if err != nil {
		remoteAddr = &net.TCPAddr{IP: []byte{0, 0, 0, 0}}
	}
	l.handler(ctx, cnc.NewConnection(
		cnc.ConnectionInputMulti(&writer{pipeWriter}),
		cnc.ConnectionOutputMulti(&reader{Reader: bufio.NewReaderSize(r.Body, 16<<10)}),
		cnc.ConnectionOnClose(r.Body),
		cnc.ConnectionRemoteAddr(http_proto.ApplyTrustedXForwardedFor(r.Header, l.trustedXForwardedFor, remoteAddr)),
		cnc.ConnectionLocalAddr(r.Context().Value(http.LocalAddrContextKey).(net.Addr)),
	))

	for {
		mb, err := pipeReader.ReadMultiBuffer()
		if err != nil {
			break
		}
		b := bytespool.Alloc(mb.Len()) // one Write is much faster than many small ones
		n := mb.Copy(b)
		buf.ReleaseMulti(mb)
		_, err = w.Write(b[:n])
		bytespool.Free(b)
		if err != nil {
			break
		}
		w.(http.Flusher).Flush()
	}
	w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
}

func (l *Listener) Close() error {
	err := l.server.Close()
	// Serve may not have registered the listener with the server yet.
	l.listener.Close()
	return err
}

func (l *Listener) Addr() net.Addr {
	return l.listener.Addr()
}

func Listen(ctx context.Context, address net.Address, port net.Port, settings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	grpcSettings := settings.ProtocolSettings.(*Config)
	var addr net.Addr
	if port == 0 {
		addr = &net.UnixAddr{Name: address.Domain(), Net: "unix"}
	} else {
		addr = &net.TCPAddr{IP: address.IP(), Port: int(port)}
	}
	listener, err := settings.FinalMask.ListenTCP(ctx, addr)
	if err != nil {
		return nil, err
	}
	if config := reality.ConfigFromStreamSettings(settings); config != nil {
		listener = goreality.NewListener(listener, config.GetREALITYConfig())
	}
	if config := tls.ConfigFromStreamSettings(settings); config != nil {
		tlsConfig := config.GetTLSConfig()
		tlsConfig.NextProtos = []string{"h2"}
		listener = gotls.NewListener(listener, tlsConfig)
	}

	service := "/" + grpcSettings.getServiceName() + "/"
	l := &Listener{
		ctx:      ctx,
		handler:  handler,
		listener: internet.NewOnceCloseListener(listener),
		tun:      service + grpcSettings.getTunStreamName(),
		tunMulti: service + grpcSettings.getTunMultiStreamName(),
	}
	if settings.SocketSettings != nil {
		l.trustedXForwardedFor = settings.SocketSettings.TrustedXForwardedFor
		if settings.SocketSettings.AcceptProxyProtocol {
			errors.LogWarning(ctx, "accepting PROXY protocol")
		}
	}

	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true) // also for REALITY
	l.server = http.Server{
		Handler:           l,
		Protocols:         protocols,
		ReadHeaderTimeout: 4 * time.Second,
		IdleTimeout:       net.ConnIdleTimeout,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          1 << 20, // old clients have only one connection
			MaxReceiveBufferPerStream:     6 << 20, // same as the client, 1 MiB per RTT is slow
			MaxReceiveBufferPerConnection: 1 << 30, // so that stalled uploads don't stop the others
			SendPingTimeout:               time.Duration(grpcSettings.IdleTimeout) * time.Second,
			PingTimeout:                   time.Duration(grpcSettings.HealthCheckTimeout) * time.Second,
		},
	}

	errors.LogDebug(ctx, "gRPC listen for tun `", l.tun, "` multi tun `", l.tunMulti, "`")
	go func() {
		if err := l.server.Serve(l.listener); err != nil {
			errors.LogInfoInner(ctx, err, "Listener for gRPC ended")
		}
	}()

	return l, nil
}
