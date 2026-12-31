package grpc

import (
	"bufio"
	"context"
	gotls "crypto/tls"
	"io"
	"net/http"
	"net/http/httptrace"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type dialer struct {
	ctx           context.Context
	cancel        context.CancelFunc
	settings      *internet.MemoryStreamConfig
	tlsConfig     *tls.Config
	realityConfig *reality.Config
	header        http.Header
	transport     *http2.Transport
}

func NewDialer(ctx context.Context, streamSettings *internet.MemoryStreamConfig) (internet.Dialer, error) {
	d := &dialer{
		settings:      streamSettings,
		tlsConfig:     tls.ConfigFromStreamSettings(streamSettings),
		realityConfig: reality.ConfigFromStreamSettings(streamSettings),
	}
	d.ctx, d.cancel = context.WithCancel(ctx)

	config := streamSettings.ProtocolSettings.(*Config)
	browser, userAgent := http2.Chromium, "chrome"
	if d.tlsConfig != nil {
		browser, userAgent = tls.GetBrowser(d.tlsConfig.Fingerprint)
	}
	if d.realityConfig != nil {
		browser, userAgent = tls.GetBrowser(d.realityConfig.Fingerprint)
	}
	if config.UserAgent != "" {
		userAgent = config.UserAgent
	}
	d.header = http.Header{"Content-Type": {"application/grpc"}, "Te": {"trailers"}, "User-Agent": {userAgent}}
	utils.TryDefaultHeadersWith(d.header, "fetch")

	d.transport = &http2.Transport{
		DialTLSContext:     d.dialTLS,
		AllowHTTP:          true,
		DisableCompression: true,
		Browser:            browser,
		IdleConnTimeout:    net.ConnIdleTimeout,
		PingTimeout:        time.Duration(config.HealthCheckTimeout) * time.Second,
	}
	if config.InitialWindowsSize > 65535 {
		d.transport.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: int(config.InitialWindowsSize)}
	}
	d.transport.ReadIdleTimeout = -1 // no PING by default, old servers close connections that send it too often
	if config.IdleTimeout > 0 || config.HealthCheckTimeout > 0 || config.PermitWithoutStream {
		d.transport.ReadIdleTimeout = time.Duration(max(config.IdleTimeout, 10)) * time.Second
	}
	return d, nil
}

func (d *dialer) Close() error {
	d.cancel()
	d.transport.CloseIdleConnections()
	return nil
}

func (d *dialer) dialTLS(ctx context.Context, _, addr string, _ *gotls.Config) (net.Conn, error) {
	// the inbound of the first caller has nothing to do with the shared connection
	ctx, cancel := context.WithTimeout(session.ContextWithInbound(ctx, nil), 10*time.Second)
	defer cancel()
	dest, err := net.ParseDestination("tcp:" + addr)
	if err != nil {
		return nil, err
	}
	conn, err := d.settings.FinalMask.DialTCP(ctx, dest)
	if err != nil {
		return nil, err
	}
	if d.realityConfig != nil {
		return reality.UClient(conn, d.realityConfig, ctx, dest)
	}
	if d.tlsConfig != nil {
		gotlsConfig := d.tlsConfig.GetTLSConfig(tls.WithDestination(dest))
		if fingerprint := tls.GetFingerprint(d.tlsConfig.Fingerprint); fingerprint != nil {
			conn = tls.UClient(conn, gotlsConfig, fingerprint)
		} else {
			conn = tls.Client(conn, gotlsConfig)
		}
		if err := conn.(tls.Interface).HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func (d *dialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	errors.LogInfo(ctx, "creating connection to ", dest)

	config := d.settings.ProtocolSettings.(*Config)
	url := "https://"
	if d.tlsConfig == nil && d.realityConfig == nil {
		url = "http://"
	}
	url += dest.NetAddr() + "/" + config.getServiceName() + "/"
	if config.MultiMode {
		url += config.getTunMultiStreamName()
	} else {
		url += config.getTunStreamName()
	}
	errors.LogDebug(ctx, "using gRPC URL ", url)

	s := &stream{done: make(chan struct{})}
	ctx, s.cancel = xctx.ContextWithParents(context.WithoutCancel(ctx), d.ctx)
	var conn net.Conn
	gotConn := done.New()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if !gotConn.Done() { // it is called again for a retry
				conn = info.Conn
				gotConn.Close()
			}
		},
	})
	pipeReader, pipeWriter := pipe.New(pipe.WithSizeLimit(64 << 10))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &requestBody{buf.BufferedReader{Reader: pipeReader}})
	if err != nil {
		s.cancel()
		return nil, errors.New("failed to dial gRPC").Base(err)
	}
	req.Header = d.header.Clone()
	req.Header.Set("X-Padding", utils.H2Base62Pad(crypto.RandBetween(100, 1000)))
	switch {
	case config.Authority != "":
		req.Host = config.Authority
	case d.tlsConfig != nil && d.tlsConfig.ServerName != "":
		req.Host = d.tlsConfig.ServerName
	case d.realityConfig == nil && dest.Address.Family().IsDomain():
		req.Host = dest.Address.Domain()
	}

	go func() {
		defer close(s.done)
		resp, err := d.transport.RoundTrip(req)
		if err != nil {
			s.err = errors.New("failed to dial gRPC").Base(err)
			return
		}
		s.ReadCloser = resp.Body
		if status := resp.Header.Get("Grpc-Status"); resp.StatusCode != http.StatusOK || status != "" && status != "0" {
			s.err = errors.New("unexpected gRPC response ", resp.Status, ", grpc-status ", status, " ", resp.Header.Get("Grpc-Message"))
			s.cancel()
		}
	}()

	select {
	case <-gotConn.Wait():
	case <-s.done:
		if s.err != nil {
			s.cancel()
			return nil, s.err
		}
	}
	return cnc.NewConnection(
		cnc.ConnectionInputMulti(&writer{pipeWriter}),
		cnc.ConnectionOutputMulti(&reader{Reader: bufio.NewReaderSize(s, 16<<10)}),
		cnc.ConnectionOnClose(s),
		cnc.ConnectionRemoteAddr(conn.RemoteAddr()),
		cnc.ConnectionLocalAddr(conn.LocalAddr()),
	), nil
}

type requestBody struct {
	buf.BufferedReader
}

func (b *requestBody) Close() error {
	b.Interrupt()
	return nil
}

// stream reads the response, which old servers send only with their first data.
type stream struct {
	io.ReadCloser
	err    error
	done   chan struct{}
	cancel context.CancelFunc
}

func (s *stream) Read(b []byte) (int, error) {
	<-s.done
	if s.err != nil {
		return 0, s.err
	}
	return s.ReadCloser.Read(b)
}

func (s *stream) Close() error {
	time.AfterFunc(time.Second, s.cancel) // the last data may still be on its way
	return nil
}
