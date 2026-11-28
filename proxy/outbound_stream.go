package proxy

import (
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
func NewOutboundStream(conn net.Conn, link *transport.Link, header *buf.BufferedWriter, activity *signal.ActivityTimer, timeouts policy.Timeout, firstDelay time.Duration, onEmptyFirst, onFinishWrite func() error) net.Conn {
	endpoint := &outboundStream{
		Conn: conn, reader: buf.BufferedReader{Reader: link.Reader}, writer: link.Writer,
		header: header, activity: activity, timeouts: timeouts, onEmptyFirst: onEmptyFirst, onFinishWrite: onFinishWrite,
	}
	endpoint.first = time.AfterFunc(firstDelay, endpoint.flushFirst)
	if onFinishWrite != nil {
		return &halfClosingOutboundStream{endpoint}
	}
	return endpoint
}

type outboundStream struct {
	net.Conn
	reader        buf.BufferedReader
	writer        buf.Writer
	header        *buf.BufferedWriter
	activity      *signal.ActivityTimer
	timeouts      policy.Timeout
	onEmptyFirst  func() error
	onFinishWrite func() error
	first         *time.Timer

	readMu      sync.Mutex
	writeMu     sync.Mutex
	writeErr    error
	writeClosed bool
	closeOnce   sync.Once
	closeErr    error
}

func (c *outboundStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	n, err := c.reader.Read(p)
	if n > 0 {
		c.activity.Update()
	}
	if err == io.EOF {
		c.activity.SetTimeout(c.timeouts.UplinkOnly)
	}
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
	if c.writeClosed {
		return 0, io.ErrClosedPipe
	}
	if err := c.writer.WriteMultiBuffer(buf.MergeBytes(nil, p)); err != nil {
		c.writeErr = err
		c.activity.SetTimeout(0)
		return 0, err
	}
	if err := c.flush(false); err != nil {
		return 0, err
	}
	c.activity.Update()
	return len(p), nil
}

func (c *outboundStream) flushFirst() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.flush(true)
}

func (c *outboundStream) flush(empty bool) error {
	if c.header == nil || c.writeErr != nil {
		return c.writeErr
	}
	if empty && c.onEmptyFirst != nil {
		c.writeErr = c.onEmptyFirst()
	}
	if c.writeErr == nil {
		c.writeErr = c.header.SetBuffered(false)
	}
	c.header = nil
	c.onEmptyFirst = nil
	if c.writeErr != nil {
		c.activity.SetTimeout(0)
	}
	return c.writeErr
}

type halfClosingOutboundStream struct{ *outboundStream }

func (c *halfClosingOutboundStream) CloseWrite() error {
	c.first.Stop()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil || c.writeClosed {
		return c.writeErr
	}
	c.writeClosed = true
	defer c.activity.SetTimeout(c.timeouts.DownlinkOnly)
	if err := c.flush(false); err != nil {
		return err
	}
	c.writeErr = c.onFinishWrite()
	return c.writeErr
}

func (c *outboundStream) Close() error {
	c.closeOnce.Do(func() {
		c.first.Stop()
		c.closeErr = c.Conn.Close()
		c.activity.SetTimeout(0)
		c.readMu.Lock()
		c.reader.Buffer = buf.ReleaseMulti(c.reader.Buffer)
		c.readMu.Unlock()
	})
	return c.closeErr
}

// The codec may consume part of an authenticated frame before its socket
// times out. Retain the legacy application deadline behavior for this stream.
func (*outboundStream) SetDeadline(time.Time) error      { return nil }
func (*outboundStream) SetReadDeadline(time.Time) error  { return nil }
func (*outboundStream) SetWriteDeadline(time.Time) error { return nil }
