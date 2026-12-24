package tsudoku

import (
	"net"
	"sync"

	"github.com/xtls/xray-core/common/buf"
)

// udpConn masks datagrams, each decoding on its own. Datagrams that do not
// decode are dropped.
type udpConn struct {
	net.PacketConn
	dec *datagrams

	wmu sync.Mutex
	enc *datagramEncoder
	out []byte
}

func newUDPConn(conn net.PacketConn, cfg *Config, tx dir) *udpConn {
	l := cfg.layout()
	return &udpConn{
		PacketConn: conn,
		dec:        newDatagrams(cfg.derive(datagramLabel, tx^1, nil), l),
		enc:        newDatagrams(cfg.derive(datagramLabel, tx, nil), l).newEncoder(cfg.PaddingRate),
	}
}

func (c *udpConn) ReadFrom(p []byte) (int, net.Addr, error) {
	raw, copied := p, len(p) < buf.Size
	if copied { // a masked datagram may not fit p: read it whole elsewhere
		b := buf.New()
		defer b.Release()
		raw = b.Extend(buf.Size)
	}
	for {
		n, addr, err := c.PacketConn.ReadFrom(raw)
		if err != nil {
			return 0, addr, err
		}
		m, err := c.dec.Decode(raw, raw[:n]) // in place
		if err != nil {
			continue
		}
		if copied {
			m = copy(p, raw[:m])
		}
		return m, addr, nil
	}
}

func (c *udpConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.out = c.enc.Append(c.out[:0], p)
	if _, err := c.PacketConn.WriteTo(c.out, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}
