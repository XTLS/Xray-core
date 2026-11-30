package websocket

import (
	"context"
	_ "embed"
	"encoding/base64"
	"io"
	"os"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/browser_dialer"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// Dial dials a WebSocket connection to the given destination.
func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	errors.LogInfo(ctx, "creating connection to ", dest)
	var conn net.Conn
	if streamSettings.ProtocolSettings.(*Config).Ed > 0 {
		ctx, cancel := context.WithCancel(ctx)
		conn = &delayDialConn{
			changed:        make(chan struct{}),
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

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}

func dialWebSocket(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig, ed []byte) (net.Conn, error) {
	wsSettings := streamSettings.ProtocolSettings.(*Config)

	dialer := &websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			var conn net.Conn
			var err error
			if streamSettings.FinalMask != nil {
				conn, err = streamSettings.FinalMask.DialTCP(ctx, dest)
			} else {
				conn, err = internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
			}
			if err != nil {
				return nil, errors.New("failed to dial to dest").Base(err)
			}
			return conn, err
		},
		ReadBufferSize:   4 * 1024,
		WriteBufferSize:  4 * 1024,
		HandshakeTimeout: time.Second * 8,
	}

	protocol := "ws"

	tConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tConfig != nil {
		protocol = "wss"
		tlsConfig := tConfig.GetTLSConfig(tls.WithDestination(dest), tls.WithNextProto("http/1.1"))
		dialer.TLSClientConfig = tlsConfig
		if fingerprint := tls.GetFingerprint(tConfig.Fingerprint); fingerprint != nil {
			dialer.NetDialTLSContext = func(_ context.Context, _, addr string) (net.Conn, error) {
				// Like the NetDial in the dialer
				var pconn net.Conn
				var err error
				if streamSettings.FinalMask != nil {
					pconn, err = streamSettings.FinalMask.DialTCP(ctx, dest)
				} else {
					pconn, err = internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
				}
				if err != nil {
					return nil, errors.New("failed to dial to dest").Base(err)
				}

				// TLS and apply the handshake
				cn := tls.UClient(pconn, tlsConfig, fingerprint).(*tls.UConn)
				if err := cn.WebsocketHandshakeContext(ctx); err != nil {
					errors.LogErrorInner(ctx, err, "failed to dial to "+addr)
					return nil, err
				}
				if !tlsConfig.InsecureSkipVerify {
					if err := cn.VerifyHostname(tlsConfig.ServerName); err != nil {
						errors.LogErrorInner(ctx, err, "failed to dial to "+addr)
						return nil, err
					}
				}
				return cn, nil
			}
		}
	}

	if browser_dialer.HasBrowserDialer() {
		// For Browser Dialer's optimized IP and non-standard port
		host := wsSettings.Host
		if host == "" && tConfig.ServerName != "" {
			host = tConfig.ServerName
		}
		if host == "" {
			host = dest.Address.String()
		}
		if !(protocol == "ws" && dest.Port == 80) && !(protocol == "wss" && dest.Port == 443) {
			host += ":" + dest.Port.String()
		}
		uri := protocol + "://" + host + wsSettings.GetNormalizedPath()

		conn, err := browser_dialer.DialWS(uri, ed)
		if err != nil {
			return nil, err
		}

		return NewConnection(conn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
	}

	host := dest.Address.String()
	if !(protocol == "ws" && dest.Port == 80) && !(protocol == "wss" && dest.Port == 443) {
		host += ":" + dest.Port.String()
	}
	uri := protocol + "://" + host + wsSettings.GetNormalizedPath()

	header := wsSettings.GetRequestHeader()
	// See dialer.DialContext()
	header.Set("Host", wsSettings.Host)
	if header.Get("Host") == "" && tConfig != nil {
		header.Set("Host", tConfig.ServerName)
	}
	if header.Get("Host") == "" {
		header.Set("Host", dest.Address.String())
	}
	if ed != nil {
		// RawURLEncoding is support by both V2Ray/V2Fly and XRay.
		header.Set("Sec-WebSocket-Protocol", base64.RawURLEncoding.EncodeToString(ed))
	}

	conn, resp, err := dialer.DialContext(ctx, uri, header)
	if err != nil {
		var reason string
		if resp != nil {
			reason = resp.Status
		}
		return nil, errors.New("failed to dial to (", uri, "): ", reason).Base(err)
	}

	return NewConnection(conn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
}

type delayDialConn struct {
	ctx            context.Context
	cancel         context.CancelFunc
	dest           net.Destination
	streamSettings *internet.MemoryStreamConfig

	mu         sync.Mutex
	conn       net.Conn
	dialing    bool
	err        error
	changed    chan struct{}
	readUntil  time.Time
	writeUntil time.Time

	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (d *delayDialConn) connection() net.Conn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conn
}

func (d *delayDialConn) LocalAddr() net.Addr {
	if conn := d.connection(); conn != nil {
		return conn.LocalAddr()
	}
	return nil
}

func (d *delayDialConn) RemoteAddr() net.Addr {
	if conn := d.connection(); conn != nil {
		return conn.RemoteAddr()
	}
	return nil
}

func (d *delayDialConn) Write(b []byte) (int, error) {
	d.mu.Lock()
	first := !d.dialing && d.err == nil && d.ctx.Err() == nil
	deadline := d.writeUntil
	if first && expired(deadline) {
		d.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	if first {
		d.dialing = true
	}
	d.mu.Unlock()

	var conn net.Conn
	var err error
	if !first {
		conn, err = d.wait(false)
		if err != nil {
			return 0, err
		}
	}

	// Reserve the first frame before publishing the connection. Other writers
	// wait for publication without blocking Close or deadline updates.
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if first {
		ed := b
		if len(ed) > int(d.streamSettings.ProtocolSettings.(*Config).Ed) {
			ed = nil
		}
		conn, err = d.dial(ed, deadline)
		if err != nil {
			return 0, err
		}
		if ed != nil {
			return len(ed), nil
		}
	}
	return conn.Write(b)
}

func (d *delayDialConn) dial(ed []byte, deadline time.Time) (net.Conn, error) {
	ctx := d.ctx
	if !deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	conn, err := dialWebSocket(ctx, d.dest, d.streamSettings, ed)

	d.mu.Lock()
	switch {
	case d.err != nil:
		err = d.err
	case d.ctx.Err() != nil:
		err = d.ctx.Err()
	case ctx.Err() == context.DeadlineExceeded || expired(d.writeUntil):
		err = os.ErrDeadlineExceeded
	case err != nil:
		err = errors.New("failed to dial WebSocket").Base(err)
	default:
		if !d.readUntil.IsZero() {
			err = conn.SetReadDeadline(d.readUntil)
		}
		if err == nil && !d.writeUntil.IsZero() {
			err = conn.SetWriteDeadline(d.writeUntil)
		}
	}
	if err == nil {
		d.conn = conn
	} else {
		d.err = err
		d.cancel()
	}
	d.notify()
	d.mu.Unlock()
	if err != nil && conn != nil {
		conn.Close()
	}
	return conn, err
}

func (d *delayDialConn) Read(b []byte) (int, error) {
	conn, err := d.wait(true)
	if err != nil {
		return 0, err
	}
	d.readMu.Lock()
	defer d.readMu.Unlock()
	return conn.Read(b)
}

func (d *delayDialConn) wait(read bool) (net.Conn, error) {
	for {
		d.mu.Lock()
		conn, err, changed := d.conn, d.err, d.changed
		deadline := d.writeUntil
		if read {
			deadline = d.readUntil
		}
		if err == nil && conn == nil {
			err = d.ctx.Err()
		}
		d.mu.Unlock()
		if err != nil || conn != nil {
			return conn, err
		}
		if expired(deadline) {
			return nil, os.ErrDeadlineExceeded
		}
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			timeout = time.After(time.Until(deadline))
		}
		select {
		case <-changed:
		case <-d.ctx.Done():
		case <-timeout:
		}
	}
}

func expired(deadline time.Time) bool {
	return !deadline.IsZero() && time.Until(deadline) <= 0
}

// notify wakes waiters. Callers hold mu.
func (d *delayDialConn) notify() {
	close(d.changed)
	d.changed = make(chan struct{})
}

func (d *delayDialConn) Close() error {
	d.mu.Lock()
	if d.err != nil {
		d.mu.Unlock()
		return nil
	}
	d.err = io.ErrClosedPipe
	conn := d.conn
	d.notify()
	d.mu.Unlock()
	d.cancel()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (d *delayDialConn) SetDeadline(t time.Time) error {
	return d.setDeadline(t, true, true)
}

func (d *delayDialConn) SetReadDeadline(t time.Time) error {
	return d.setDeadline(t, true, false)
}

func (d *delayDialConn) SetWriteDeadline(t time.Time) error {
	return d.setDeadline(t, false, true)
}

func (d *delayDialConn) setDeadline(t time.Time, read, write bool) error {
	d.mu.Lock()
	conn, err := d.conn, d.err
	if err == nil && conn == nil {
		if read {
			d.readUntil = t
		}
		if write {
			d.writeUntil = t
		}
		d.notify()
	}
	d.mu.Unlock()
	if err != nil || conn == nil {
		return err
	}
	if read {
		if err := conn.SetReadDeadline(t); err != nil {
			return err
		}
	}
	if write {
		// Gorilla treats changing the write deadline as a writer operation.
		d.writeMu.Lock()
		defer d.writeMu.Unlock()
		return conn.SetWriteDeadline(t)
	}
	return nil
}
