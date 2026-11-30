package tsudoku

import (
	"net"
	"sync"
	"time"
)

type udpConn struct {
	net.PacketConn
	enc    *DatagramEncoder
	dec    *Datagrams
	rmu    sync.Mutex
	wmu    sync.Mutex
	rbuf   []byte
	wbuf   []byte
	client bool
}

func newUDPConn(raw net.PacketConn, cfg *Config, client bool) (net.PacketConn, error) {
	k := cfg.keys()
	encDir, decDir := Up, Down
	if !client {
		encDir, decDir = Down, Up
	}
	encDatas := NewDatagrams(k, encDir)
	decDatas := NewDatagrams(k, decDir)
	return &udpConn{
		PacketConn: raw,
		enc:        encDatas.NewEncoder(cfg.rate()),
		dec:        decDatas,
		rbuf:       make([]byte, 65535),
		wbuf:       make([]byte, 0, 8192),
		client:     client,
	}, nil
}

func (c *udpConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	for {
		nr, a, e := c.PacketConn.ReadFrom(c.rbuf)
		if e != nil {
			return 0, a, e
		}
		if nr == 0 || nr%5 != 0 {
			continue
		}
		need := nr / 5 * 4
		dst := p
		buffered := false
		if len(p) < need {
			dst = make([]byte, need)
			buffered = true
		}
		nn, de := c.dec.Decode(dst, c.rbuf[:nr])
		if de != nil || nn == 0 {
			continue
		}
		if buffered {
			if len(p) < nn {
				continue
			}
			copy(p, dst[:nn])
		}
		return nn, a, nil
	}
}

func (c *udpConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	c.wbuf = c.enc.Append(c.wbuf[:0], p)
	if _, err = c.PacketConn.WriteTo(c.wbuf, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *udpConn) Close() error {
	return c.PacketConn.Close()
}

func (c *udpConn) LocalAddr() net.Addr {
	return c.PacketConn.LocalAddr()
}

func (c *udpConn) SetDeadline(t time.Time) error {
	return c.PacketConn.SetDeadline(t)
}

func (c *udpConn) SetReadDeadline(t time.Time) error {
	return c.PacketConn.SetReadDeadline(t)
}

func (c *udpConn) SetWriteDeadline(t time.Time) error {
	return c.PacketConn.SetWriteDeadline(t)
}

var _ net.PacketConn = (*udpConn)(nil)
