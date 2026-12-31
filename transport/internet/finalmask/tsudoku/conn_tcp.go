package tsudoku

import (
	"errors"
	"net"
	"sync"
)

// writeChunk bounds how much plaintext one encode pass takes, and with it
// the encode buffer of a connection. A write of one chunk at most is
// blurred with random padding: such writes are the ones whose length shows
// on the wire, while TCP cuts longer, bulk ones into segments anyway, so
// they stay free of the cost.
const writeChunk = 32 << 10

// tcpConn masks a stream: ASCII for the first handshakeBytes of each
// direction, packed after them. Read and Write may run concurrently with
// each other.
type tcpConn struct {
	net.Conn
	cfg    *Config
	tx, rx dir

	wmu  sync.Mutex
	aenc *asciiEncoder  // until handshakeBytes are sent
	enc  *packedEncoder // after
	sent int
	wpre [handshakeBytes]byte
	out  []byte // encode buffer

	adec  *asciiDecoder  // until handshakeBytes are read
	dec   *packedDecoder // after
	got   int
	rpre  [handshakeBytes]byte
	rbuf  []byte // read buffer of the ASCII stream
	in    []byte // raw bytes read but not yet decoded
	part  [5]byte
	have  int    // of part: a raw partial group
	extra []byte // decoded bytes a short Read could not take
}

func newTCPConn(conn net.Conn, cfg *Config, tx dir) *tcpConn {
	l := cfg.layout()
	return &tcpConn{
		Conn: conn,
		cfg:  cfg,
		tx:   tx,
		rx:   tx ^ 1,
		aenc: newASCII(cfg.Key, asciiLabel+dirNames[tx]).newEncoder(l, cfg.PaddingRate),
		adec: newASCII(cfg.Key, asciiLabel+dirNames[tx^1]).newDecoder(l),
	}
}

func (c *tcpConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	n := 0
	if c.enc == nil {
		n = min(len(p), handshakeBytes-c.sent)
		c.out = c.aenc.Append(c.out, p[:n])
		if c.sent += copy(c.wpre[c.sent:], p[:n]); c.sent == handshakeBytes {
			c.enc = newPackedEncoder(c.cfg.derive(sessionLabel, c.tx, c.wpre[:]), c.cfg.layout(), c.cfg.PaddingRate)
			c.aenc = nil
		}
	}
	short := len(p)-n <= writeChunk
	written := 0 // bytes of p on the wire, which a failed write reports
	for {
		k := min(len(p)-n, writeChunk)
		if c.enc != nil {
			if short {
				c.out = c.enc.AppendBlurred(c.out, p[n:])
			} else {
				c.out = c.enc.Append(c.out, p[n:n+k])
			}
		}
		if len(c.out) > 0 {
			_, err := c.Conn.Write(c.out)
			c.out = c.out[:0]
			if err != nil {
				return written, err
			}
		}
		if n += k; n == len(p) {
			return n, nil
		}
		written = n
	}
}

func (c *tcpConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.dec == nil {
		return c.readASCII(p)
	}
	if len(c.extra) > 0 {
		n := copy(p, c.extra)
		c.extra = c.extra[n:]
		return n, nil
	}
	if len(p) < 64 { // too short to decode into: go through a scratch buffer
		var b [64]byte
		n, err := c.Read(b[:])
		k := copy(p, b[:n])
		c.extra = append(c.extra[:0], b[k:n]...)
		return k, err
	}
	for {
		// Decode in place: the carried partial group first, then raw input.
		h := copy(p, c.part[:c.have])
		var n int
		var err error
		if len(c.in) > 0 {
			n = copy(p[h:], c.in)
			c.in = c.in[n:]
		} else {
			n, err = c.Conn.Read(p[h:])
		}
		whole := (h + n) / 5 * 5
		m, derr := c.dec.Decode(p, p[:whole])
		if derr != nil {
			return m, derr
		}
		c.have = copy(c.part[:], p[whole:h+n])
		if m > 0 || err != nil {
			return m, err
		}
	}
}

// readASCII reads the first handshakeBytes of the direction, then sets up
// the packed decoder; raw bytes read past them stay in c.in.
func (c *tcpConn) readASCII(p []byte) (int, error) {
	p = p[:min(len(p), handshakeBytes-c.got)]
	for {
		if len(c.in) == 0 {
			if c.rbuf == nil {
				c.rbuf = make([]byte, 4096)
			}
			n, err := c.Conn.Read(c.rbuf)
			if n == 0 {
				if err == nil {
					continue
				}
				return 0, err
			}
			c.in = c.rbuf[:n]
		}
		n, used, err := c.adec.Decode(p, c.in)
		c.in = c.in[used:]
		if err != nil {
			return 0, err
		}
		if n == 0 {
			continue
		}
		if c.got += copy(c.rpre[c.got:], p[:n]); c.got == handshakeBytes {
			c.dec = newPackedDecoder(c.cfg.derive(sessionLabel, c.rx, c.rpre[:]), c.cfg.layout())
			c.adec, c.rbuf = nil, nil // c.in keeps what it still holds
		}
		return n, nil
	}
}

// CloseWrite half-closes the wrapped connection, as REALITY and others
// expect of a TCP connection. Every write ends on a whole group, so no
// partial group is left to flush.
func (c *tcpConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
