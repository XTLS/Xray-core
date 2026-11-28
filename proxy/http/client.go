package http

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"sync"
	"text/template"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

type Client struct {
	server        *protocol.ServerSpec
	policyManager policy.Manager
	header        []*Header
}

type h2Conn struct {
	rawConn net.Conn
	h2Conn  *http2.ClientConn
}

var (
	cachedH2Mutex sync.Mutex
	cachedH2Conns map[net.Destination]h2Conn
)

// NewClient create a new http client based on the given config.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config.Server == nil {
		return nil, errors.New(`no target server found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	v := core.MustFromContext(ctx)
	return &Client{
		server:        server,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
		header:        config.Header,
	}, nil
}

// Process implements proxy.Outbound.Process. We first create a socket tunnel via HTTP CONNECT method, then redirect all inbound traffic to that tunnel.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified.")
	}
	ob.Name = "http"
	ob.CanSpliceCopy = 2
	target := ob.Target
	if target.Network == net.Network_UDP {
		return errors.New("UDP is not supported by HTTP outbound")
	}

	var mbuf buf.MultiBuffer
	if reader, ok := link.Reader.(buf.TimeoutReader); ok {
		// Don't wait forever: server-first protocols (SMTP, FTP, MySQL...) send nothing until the server greets.
		mbuf, _ = reader.ReadMultiBufferTimeout(time.Millisecond * 500)
	} else {
		mbuf, _ = link.Reader.ReadMultiBuffer()
	}
	len := mbuf.Len()
	firstPayload := bytespool.Alloc(len)
	mbuf, _ = buf.SplitBytes(mbuf, firstPayload)
	firstPayload = firstPayload[:len]

	buf.ReleaseMulti(mbuf)
	defer bytespool.Free(firstPayload)

	conn, err := c.open(ctx, dialer, target, firstPayload)
	if err != nil {
		return err
	}
	defer func() {
		if err := conn.Close(); err != nil {
			errors.LogInfoInner(ctx, err, "failed to closed connection")
		}
	}()

	p := c.policy()

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}

	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, p.Timeouts.ConnectionIdle)

	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer))
	}
	responseFunc := func() error {
		ob.CanSpliceCopy = 1
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer))
	}

	if newCtx != nil {
		ctx = newCtx
	}

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

// DialNative opens the HTTP CONNECT tunnel and transfers ownership to the caller.
func (c *Client) DialNative(ctx context.Context, dialer internet.Dialer) (net.Conn, error) {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || !outbounds[len(outbounds)-1].Target.IsValid() {
		return nil, errors.New("target not specified.")
	}
	ob := outbounds[len(outbounds)-1]
	if ob.Target.Network != net.Network_TCP {
		return nil, routing.ErrNativeDialUnsupported
	}
	ob.Name = "http"
	ob.CanSpliceCopy = 2
	timeouts := c.policy().Timeouts
	ctx, cancel := context.WithTimeout(ctx, timeouts.Handshake)
	defer cancel()
	conn, err := c.open(ctx, dialer, ob.Target, nil)
	if err != nil {
		return nil, err
	}
	return proxy.WithOutboundPolicy(conn, timeouts), nil
}

func (c *Client) policy() policy.Session {
	var level uint32
	if user := c.server.User; user != nil {
		level = user.Level
	}
	return c.policyManager.ForLevel(level)
}

func (c *Client) open(ctx context.Context, dialer internet.Dialer, target net.Destination, firstPayload []byte) (net.Conn, error) {
	header, err := fillRequestHeader(ctx, c.header)
	if err != nil {
		return nil, errors.New("failed to fill out header").Base(err)
	}
	targetAddr := target.NetAddr()
	var conn net.Conn
	if err := retry.ExponentialBackoff(5, 100).On(func() error {
		if ctx.Err() != nil {
			return nil
		}
		tunnel, err := setUpHTTPTunnel(ctx, c.server.Destination, targetAddr, c.server.User, dialer, header, firstPayload)
		if err != nil {
			return err
		}
		if _, h2 := tunnel.(*http2Conn); !h2 && len(firstPayload) != 0 {
			if _, err := tunnel.Write(firstPayload); err != nil {
				tunnel.Close()
				return err
			}
		}
		conn = tunnel
		return nil
	}); err != nil {
		return nil, errors.New("failed to find an available destination").Base(err)
	}
	if conn == nil {
		return nil, ctx.Err()
	}
	return conn, nil
}

// fillRequestHeader will fill out the template of the headers
func fillRequestHeader(ctx context.Context, header []*Header) ([]*Header, error) {
	if len(header) == 0 {
		return header, nil
	}

	inbound := session.InboundFromContext(ctx)
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]

	var src net.Destination
	if inbound != nil {
		src = inbound.Source
	} else {
		src = net.TCPDestination(net.AnyIP, 0)
	}

	data := struct {
		Source net.Destination
		Target net.Destination
	}{
		Source: src,
		Target: ob.Target,
	}

	filled := make([]*Header, len(header))
	for i, h := range header {
		tmpl, err := template.New(h.Key).Parse(h.Value)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer

		if err = tmpl.Execute(&buf, data); err != nil {
			return nil, err
		}
		filled[i] = &Header{Key: h.Key, Value: buf.String()}
	}

	return filled, nil
}

// setUpHTTPTunnel will create a socket tunnel via HTTP CONNECT method
func setUpHTTPTunnel(ctx context.Context, dest net.Destination, target string, user *protocol.MemoryUser, dialer internet.Dialer, header []*Header, firstPayload []byte) (net.Conn, error) {
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Header: make(http.Header),
		Host:   target,
	}

	if user != nil && user.Account != nil {
		account := user.Account.(*Account)
		auth := account.GetUsername() + ":" + account.GetPassword()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}

	for _, h := range header {
		req.Header.Set(h.Key, h.Value)
	}
	utils.TryDefaultHeadersWith(req.Header, "nav")

	connectHTTP1 := func(rawConn net.Conn) (net.Conn, error) {
		stop := context.AfterFunc(ctx, func() { rawConn.Close() })
		defer stop()
		req.Header.Set("Proxy-Connection", "Keep-Alive")

		err := req.Write(rawConn)
		if err != nil {
			rawConn.Close()
			return nil, err
		}

		reader := bufio.NewReader(rawConn)
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			rawConn.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			rawConn.Close()
			return nil, errors.New("Proxy responded with non 200 code: " + resp.Status)
		}
		if !stop() {
			return nil, ctx.Err()
		}
		// Tunneled bytes (e.g. a server-first greeting) may arrive in the same read as the 200 response.
		if n := reader.Buffered(); n > 0 {
			early, _ := reader.Peek(n)
			return &earlyDataConn{Conn: rawConn, early: early}, nil
		}
		return rawConn, nil
	}

	connectHTTP2 := func(rawConn net.Conn, h2clientConn *http2.ClientConn) (net.Conn, error) {
		// Cancellation belongs to setup until the logical stream is handed off.
		streamCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		pr, pw := io.Pipe()
		req := req.WithContext(streamCtx)
		req.Body = pr

		var firstWritten chan error
		if len(firstPayload) != 0 {
			firstWritten = make(chan error, 1)
			go func() {
				_, err := pw.Write(firstPayload)
				firstWritten <- err
			}()
		}

		resp, err := h2clientConn.RoundTrip(req)
		if err == nil && resp.StatusCode != http.StatusOK {
			err = errors.New("Proxy responded with non 200 code: " + resp.Status)
		}
		if err != nil {
			pw.CloseWithError(err)
		}
		if firstWritten != nil {
			select {
			case writeErr := <-firstWritten:
				if err == nil {
					err = writeErr
				}
			case <-ctx.Done():
				err = ctx.Err()
				pw.CloseWithError(err)
				<-firstWritten
			}
		}
		if err == nil && !stop() {
			err = ctx.Err()
		}
		if err != nil {
			pw.CloseWithError(err)
			cancel()
			if resp != nil {
				resp.Body.Close()
			}
			return nil, err
		}
		return &http2Conn{Conn: rawConn, in: pw, out: resp.Body, cancel: cancel}, nil
	}

	cachedH2Mutex.Lock()
	cachedConn, cachedConnFound := cachedH2Conns[dest]
	cachedH2Mutex.Unlock()

	if cachedConnFound {
		rc, cc := cachedConn.rawConn, cachedConn.h2Conn
		if cc.CanTakeNewRequest() {
			proxyConn, err := connectHTTP2(rc, cc)
			if err != nil {
				return nil, err
			}

			return proxyConn, nil
		}
	}

	rawConn, err := dialer.Dial(ctx, dest)
	if err != nil {
		return nil, err
	}

	iConn := stat.TryUnwrapStatsConn(rawConn)

	nextProto := ""
	if tlsConn, ok := iConn.(*tls.Conn); ok {
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	} else if tlsConn, ok := iConn.(*tls.UConn); ok {
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	}

	switch nextProto {
	case "", "http/1.1":
		return connectHTTP1(rawConn)
	case "h2":
		t := http2.Transport{}
		h2clientConn, err := t.NewClientConn(rawConn)
		if err != nil {
			rawConn.Close()
			return nil, err
		}

		proxyConn, err := connectHTTP2(rawConn, h2clientConn)
		if err != nil {
			rawConn.Close()
			return nil, err
		}

		cachedH2Mutex.Lock()
		if cachedH2Conns == nil {
			cachedH2Conns = make(map[net.Destination]h2Conn)
		}

		cachedH2Conns[dest] = h2Conn{
			rawConn: rawConn,
			h2Conn:  h2clientConn,
		}
		cachedH2Mutex.Unlock()

		return proxyConn, err
	default:
		rawConn.Close()
		return nil, errors.New("negotiated unsupported application layer protocol: " + nextProto)
	}
}

type http2Conn struct {
	net.Conn
	in     *io.PipeWriter
	out    io.ReadCloser
	cancel context.CancelFunc
}

func (h *http2Conn) Read(p []byte) (n int, err error) {
	return h.out.Read(p)
}

func (h *http2Conn) Write(p []byte) (n int, err error) {
	return h.in.Write(p)
}

func (h *http2Conn) Close() error {
	h.cancel()
	h.in.Close()
	return h.out.Close()
}

func (h *http2Conn) CloseWrite() error { return h.in.Close() }

// HTTP/2 shares the carrier. A tunnel must not set deadlines on other streams.
func (h *http2Conn) SetDeadline(time.Time) error      { return nil }
func (h *http2Conn) SetReadDeadline(time.Time) error  { return nil }
func (h *http2Conn) SetWriteDeadline(time.Time) error { return nil }

// earlyDataConn returns the bytes read ahead together with the CONNECT response before reading from Conn.
type earlyDataConn struct {
	net.Conn
	readMu sync.Mutex
	early  []byte
}

func (c *earlyDataConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	if len(c.early) > 0 {
		n := copy(p, c.early)
		c.early = c.early[n:]
		c.readMu.Unlock()
		return n, nil
	}
	c.readMu.Unlock()
	return c.Conn.Read(p)
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
