package tsudoku

import (
	"io"
	"net"
	"sync"
)

const tcpBufSize = 32 << 10

type tcpConn struct {
	net.Conn
	r      *PackedDecoder
	w      *PackedEncoder
	rmu    sync.Mutex
	wmu    sync.Mutex
	rpend  []byte
	rin    []byte
	wbuf   []byte
	client bool
}

func newTCPConn(raw net.Conn, cfg *Config, client bool) (net.Conn, error) {
	k := cfg.keys()
	rate := cfg.rate()
	c := &tcpConn{
		Conn:   raw,
		client: client,
		rpend:  make([]byte, 0, 4096),
		rin:    make([]byte, 0, 8),
		wbuf:   make([]byte, 0, tcpBufSize),
	}
	if client {
		c.w = NewPackedEncoder(k, Up, rate)
		c.r = NewPackedDecoder(k, Down)
	} else {
		c.w = NewPackedEncoder(k, Down, rate)
		c.r = NewPackedDecoder(k, Up)
	}
	return c, nil
}

func (c *tcpConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	if len(c.rpend) > 0 {
		n := copy(p, c.rpend)
		c.rpend = c.rpend[n:]
		return n, nil
	}

	tmp := make([]byte, tcpBufSize)
	for {
		nr, err := c.Conn.Read(tmp)
		if nr > 0 {
			c.rin = append(c.rin, tmp[:nr]...)
			usable := len(c.rin) / 5 * 5
			if usable == 0 {
				if err != nil {
					return 0, err
				}
				continue
			}
			chunk := c.rin[:usable]
			c.rin = c.rin[usable:]
			out := make([]byte, usable/5*4)
			n := c.r.Decode(out, chunk)
			if n == 0 {
				if err != nil {
					return 0, err
				}
				continue
			}
			nn := copy(p, out[:n])
			if nn < n {
				c.rpend = append(c.rpend[:0], out[nn:n]...)
			}
			return nn, err
		}
		if err != nil {
			return 0, err
		}
	}
}

func (c *tcpConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()

	c.wbuf = c.w.Append(c.wbuf[:0], p)
	if err := writeAll(c.Conn, c.wbuf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func writeAll(conn net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := conn.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func (c *tcpConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *tcpConn) Close() error {
	return c.Conn.Close()
}

func (c *tcpConn) TcpMaskConn()      {}
func (c *tcpConn) RawConn() net.Conn { return c.Conn }
func (c *tcpConn) Splice() bool      { return false }

var _ net.Conn = (*tcpConn)(nil)
var _ io.Reader = (*tcpConn)(nil)
var _ io.Writer = (*tcpConn)(nil)
