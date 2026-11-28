package proxy

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
)

// NewOutboundStream lets the application drive an established outbound codec directly.
func NewOutboundStream(conn net.Conn, link *transport.Link, header *buf.BufferedWriter, activity *signal.ActivityTimer, timeouts policy.Timeout, firstDelay time.Duration, network net.Network, onEmptyFirst func() error) net.Conn {
	endpoint := &outboundStream{
		outboundConn: outboundConn{Conn: conn, timeouts: timeouts, timer: activity},
		reader:       buf.BufferedReader{Reader: link.Reader}, writer: link.Writer,
		header: header, onEmptyFirst: onEmptyFirst,
	}
	if network == net.Network_UDP {
		endpoint.reader.Splitter = buf.SplitFirstBytes
		endpoint.packet = true
	}
	endpoint.first = time.AfterFunc(firstDelay, endpoint.flushFirst)
	return endpoint
}

type outboundStream struct {
	outboundConn
	reader       buf.BufferedReader
	writer       buf.Writer
	packet       bool
	header       *buf.BufferedWriter
	onEmptyFirst func() error
	first        *time.Timer

	readMu   sync.Mutex
	writeMu  sync.Mutex
	writeErr error
}

func (c *outboundStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	n, err := c.reader.Read(p)
	c.observeRead(n, err)
	return n, err
}

func (c *outboundStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.first.Stop()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	var err error
	if c.packet {
		err = writeOutboundPacket(c.writer, p)
	} else {
		err = c.writer.WriteMultiBuffer(buf.MergeBytes(nil, p))
	}
	if err != nil {
		c.writeErr = err
		c.timer.SetTimeout(0)
		return 0, err
	}
	if err := c.flush(false); err != nil {
		return 0, err
	}
	c.timer.Update()
	return len(p), nil
}

func (c *outboundStream) flushFirst() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.flush(true)
}

func (c *outboundStream) flush(empty bool) error {
	if c.writeErr != nil {
		return c.writeErr
	}
	if empty && c.onEmptyFirst != nil {
		c.writeErr = c.onEmptyFirst()
	}
	if c.writeErr == nil && c.header != nil {
		c.writeErr = c.header.SetBuffered(false)
	}
	c.header = nil
	c.onEmptyFirst = nil
	if c.writeErr != nil {
		c.timer.SetTimeout(0)
	}
	return c.writeErr
}

func (c *outboundStream) Close() error {
	c.first.Stop()
	err := c.outboundConn.Close()
	c.readMu.Lock()
	c.reader.Buffer = buf.ReleaseMulti(c.reader.Buffer)
	c.readMu.Unlock()
	return err
}

// The codec may consume part of an authenticated frame before its socket
// times out. Retain the legacy application deadline behavior for this stream.
func (*outboundStream) SetDeadline(time.Time) error      { return nil }
func (*outboundStream) SetReadDeadline(time.Time) error  { return nil }
func (*outboundStream) SetWriteDeadline(time.Time) error { return nil }

// WithOutboundPolicy applies the protocol's established-connection timeouts.
// The caller owns the returned endpoint independently of its dialing context.
func WithOutboundPolicy(conn net.Conn, timeouts policy.Timeout) net.Conn {
	endpoint := &outboundConn{Conn: conn, timeouts: timeouts}
	endpoint.timer = signal.CancelAfterInactivity(context.Background(), func() { endpoint.closeSocket() }, timeouts.ConnectionIdle)
	return endpoint
}

type outboundConn struct {
	net.Conn
	timeouts  policy.Timeout
	timer     *signal.ActivityTimer
	closeOnce sync.Once
	closeErr  error
}

func (c *outboundConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.observeRead(n, err)
	return n, err
}

func (c *outboundConn) observeRead(n int, err error) {
	if n > 0 {
		c.timer.Update()
	}
	if errors.Is(err, io.EOF) {
		c.timer.SetTimeout(c.timeouts.UplinkOnly)
	}
}

func (c *outboundConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.timer.Update()
	}
	return n, err
}

func (c *outboundConn) Close() error {
	err := c.closeSocket()
	c.timer.SetTimeout(0)
	return err
}

func (c *outboundConn) closeSocket() error {
	c.closeOnce.Do(func() { c.closeErr = c.Conn.Close() })
	return c.closeErr
}

// NewOutboundDatagram connects one fixed-destination packet codec to the application.
func NewOutboundDatagram(conn net.Conn, link *transport.Link, timeouts policy.Timeout) net.Conn {
	packet := &outboundDatagram{
		Conn:   conn,
		reader: buf.BufferedReader{Reader: link.Reader, Splitter: buf.SplitFirstBytes},
		writer: link.Writer,
	}
	return WithOutboundPolicy(packet, timeouts)
}

type outboundDatagram struct {
	net.Conn
	reader  buf.BufferedReader
	writer  buf.Writer
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (c *outboundDatagram) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.reader.Read(p)
}

func (c *outboundDatagram) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := writeOutboundPacket(c.writer, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func writeOutboundPacket(writer buf.Writer, payload []byte) error {
	if len(payload) > 65535 {
		return errors.New("outbound datagram exceeds the packet size limit")
	}
	packet := buf.NewWithSize(int32(len(payload)))
	_, _ = packet.Write(payload)
	return writer.WriteMultiBuffer(buf.MultiBuffer{packet})
}

func (c *outboundDatagram) Close() error {
	err := c.Conn.Close()
	c.readMu.Lock()
	c.reader.Buffer = buf.ReleaseMulti(c.reader.Buffer)
	c.readMu.Unlock()
	return err
}

type responseReader struct {
	ctx      context.Context
	cancel   context.CancelFunc
	activity *signal.ActivityTimer
	open     func() (buf.Reader, error)
	body     buf.Reader
	terminal error
}

func (r *responseReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	if r.open != nil {
		r.body, r.terminal = r.open()
		r.open = nil
	}
	for r.terminal == nil {
		data, err := r.body.ReadMultiBuffer()
		r.terminal = err
		if err := r.ctx.Err(); err != nil {
			buf.ReleaseMulti(data)
			return nil, err
		}
		if !data.IsEmpty() {
			r.activity.Update()
			return data, nil
		}
		buf.ReleaseMulti(data)
	}
	return nil, r.terminal
}

func (r *responseReader) Update() { r.activity.Update() }

func (r *responseReader) Interrupt() {
	r.cancel()
	r.activity.SetTimeout(0)
}

// OpenCodecLink delays response decoding until its owner needs the first bytes.
func OpenCodecLink(ctx context.Context, cancel context.CancelFunc, writer buf.Writer, activity *signal.ActivityTimer, openResponse func() (buf.Reader, error)) (*transport.Link, error) {
	if err := ctx.Err(); err != nil {
		cancel()
		activity.SetTimeout(0)
		return nil, err
	}
	return &transport.Link{Reader: &responseReader{ctx: ctx, cancel: cancel, activity: activity, open: openResponse}, Writer: writer}, nil
}
