package websocket

import (
	"cmp"
	"context"
	gotls "crypto/tls"
	_ "embed"
	"encoding/base64"
	"io"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/websocket"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/browser_dialer"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http/httpguts"
)

// Dial dials a WebSocket connection to the given destination.
func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	errors.LogInfo(ctx, "creating connection to ", dest)
	var conn net.Conn
	if streamSettings.ProtocolSettings.(*Config).Ed > 0 {
		ctx, cancel := context.WithCancel(ctx)
		conn = &delayDialConn{
			dialed:         make(chan bool),
			cancel:         cancel,
			ctx:            ctx,
			dest:           dest,
			streamSettings: streamSettings,
		}
	} else {
		var err error
		if conn, err = dialWebSocket(ctx, dest, streamSettings, nil); err != nil {
			return nil, errors.New("failed to dial WebSocket").Base(err)
		}
	}
	return stat.Connection(conn), nil
}

func dialWebSocket(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig, ed []byte) (net.Conn, error) {
	wsSettings := streamSettings.ProtocolSettings.(*Config)
	tConfig := tls.ConfigFromStreamSettings(streamSettings)
	host := wsSettings.Host
	if host == "" && tConfig != nil {
		host = tConfig.ServerName
	}
	if host == "" {
		host = dest.Address.String()
	}

	if browser_dialer.HasBrowserDialer() {
		// For Browser Dialer's optimized IP and non-standard port
		uri := "ws://"
		port := net.Port(80)
		if tConfig != nil {
			uri = "wss://"
			port = 443
		}
		uri += host
		if dest.Port != port {
			uri += ":" + dest.Port.String()
		}
		conn, err := browser_dialer.DialWS(uri+wsSettings.GetNormalizedPath(), ed)
		if err != nil {
			return nil, err
		}
		return NewConnection(conn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
	}

	host, err := httpguts.PunycodeHostPort(host)
	if err != nil {
		return nil, err
	}
	origin, userAgent, variant := "http://"+host, "chrome", "ws"
	var tlsConfig *gotls.Config
	if tConfig != nil {
		origin, variant = "https://"+host, "wss"
		_, userAgent = tls.GetBrowser(tConfig.Fingerprint)
		tlsConfig = tConfig.GetTLSConfig(tls.WithDestination(dest), tls.WithNextProto("http/1.1")) // may take a DNS query for ECH
	}
	header := wsSettings.GetRequestHeader(userAgent, variant)
	header.Set("Host", host)
	if len(header.Values("Origin")) == 0 {
		header.Set("Origin", origin)
	}
	if len(header.Values("User-Agent")) == 0 {
		header.Set("User-Agent", "Go-http-client/1.1")
	}
	if ed != nil {
		// RawURLEncoding is support by both V2Ray/V2Fly and XRay.
		header.Set("Sec-WebSocket-Protocol", base64.RawURLEncoding.EncodeToString(ed))
	}

	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := streamSettings.FinalMask.DialTCP(ctx, dest)
	if err != nil {
		return nil, errors.New("failed to dial to dest").Base(err)
	}
	if tConfig != nil {
		if fingerprint := tls.GetFingerprint(tConfig.Fingerprint); fingerprint != nil {
			conn = tls.UClient(conn, tlsConfig, fingerprint)
			if err := conn.(*tls.UConn).WebsocketHandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
		} else {
			conn = tls.Client(conn, tlsConfig)
		}
	}
	wsConn, err := websocket.Client(ctx, conn, wsSettings.GetNormalizedPath(), header)
	if err != nil {
		conn.Close()
		return nil, cmp.Or(ctx.Err(), err)
	}
	return NewConnection(wsConn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
}

type delayDialConn struct {
	conn           atomic.Value // net.Conn
	closed         atomic.Bool
	dialed         chan bool
	cancel         context.CancelFunc
	ctx            context.Context
	dest           net.Destination
	streamSettings *internet.MemoryStreamConfig
}

// LocalAddr returns nil until the deferred WebSocket dial has completed.
// Without this method, Go promotes LocalAddr from the embedded net.Conn; the
// embedded interface is nil before the first Write, so the promoted call panics.
func (d *delayDialConn) LocalAddr() net.Addr {
	conn := d.conn.Load()
	if conn == nil {
		return nil
	}
	return conn.(net.Conn).LocalAddr()
}

// RemoteAddr returns nil until the deferred WebSocket dial has completed.
// See LocalAddr for why an explicit method is required here.
func (d *delayDialConn) RemoteAddr() net.Addr {
	conn := d.conn.Load()
	if conn == nil {
		return nil
	}
	return conn.(net.Conn).RemoteAddr()
}

func (d *delayDialConn) Write(b []byte) (int, error) {
	if d.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	conn := d.conn.Load()
	if conn == nil {
		ed := b
		if len(ed) > int(d.streamSettings.ProtocolSettings.(*Config).Ed) {
			ed = nil
		}
		c, err := dialWebSocket(d.ctx, d.dest, d.streamSettings, ed)
		if err != nil {
			d.Close()
			return 0, errors.New("failed to dial WebSocket").Base(err)
		}
		d.conn.Store(c)
		// someone close the conn after dial success
		if d.closed.Load() {
			d.Close()
			return 0, io.ErrClosedPipe
		}
		conn = c
		close(d.dialed)
		if ed != nil {
			return len(ed), nil
		}
	}
	return conn.(net.Conn).Write(b)
}

func (d *delayDialConn) Read(b []byte) (int, error) {
	if d.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	conn := d.conn.Load()
	if conn == nil {
		select {
		case <-d.ctx.Done():
			return 0, io.ErrUnexpectedEOF
		case <-d.dialed:
		}
		conn = d.conn.Load()
	}
	return conn.(net.Conn).Read(b)
}

func (d *delayDialConn) SetDeadline(t time.Time) error {
	if d.closed.Load() {
		return io.ErrClosedPipe
	}
	conn := d.conn.Load()
	if conn == nil {
		d.setDelayedDeadline(t, d.SetDeadline)
		return nil
	}
	return conn.(net.Conn).SetDeadline(t)
}

func (d *delayDialConn) SetReadDeadline(t time.Time) error {
	if d.closed.Load() {
		return io.ErrClosedPipe
	}
	conn := d.conn.Load()
	if conn == nil {
		d.setDelayedDeadline(t, d.SetReadDeadline)
		return nil
	}
	return conn.(net.Conn).SetReadDeadline(t)
}

func (d *delayDialConn) SetWriteDeadline(t time.Time) error {
	if d.closed.Load() {
		return io.ErrClosedPipe
	}
	conn := d.conn.Load()
	if conn == nil {
		d.setDelayedDeadline(t, d.SetWriteDeadline)
		return nil
	}
	return conn.(net.Conn).SetWriteDeadline(t)
}

func (d *delayDialConn) setDelayedDeadline(t time.Time, f func(time.Time) error) {
	ctx, cancel := context.WithTimeout(d.ctx, time.Until(t))
	go func() {
		defer cancel()
		select {
		case <-d.dialed:
			f(t)
		case <-ctx.Done():
			return
		}
	}()
}

func (d *delayDialConn) Close() error {
	d.closed.Store(true)
	d.cancel()
	conn := d.conn.Load()
	if conn == nil {
		return nil
	}
	return conn.(net.Conn).Close()
}
