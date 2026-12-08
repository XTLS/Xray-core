package tsudoku

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"net"

	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// The mask has no handshake of its own: it borrows the one of the protocol
// it wraps, whatever that protocol is.
//
// Its key K is that protocol's key, which infra/conf puts in Config.Key:
// a REALITY or VLESS Encryption public key, a Shadowsocks 2022 or WireGuard
// key, or else the credential of the only user.
//
// Over TCP, each direction sends its first handshakeBytes bytes, the start
// of the wrapped handshake, through the 4-hint ASCII codec, under tables
// keyed by K. Those bytes carry the randomness of the wrapped handshake
// (TLS randoms and key shares, Shadowsocks salts, VMess auth IDs, ...), so
// the rest of the direction goes through the 5-hint packed codec keyed by
//
//	HMAC-SHA256(K, "tsudoku up" or "tsudoku down" || those bytes),
//
// tables that differ per connection and per direction, the template
// changing every epoch. The two directions switch on their own, each after
// its own bytes: neither waits for the other, whichever side speaks first
// and however little it says.
//
// Over UDP every datagram decodes on its own through the datagram codec,
// keyed by HMAC-SHA256(K, "tsudoku datagram up" or "... down"); datagrams
// are as large as the wrapped protocol makes them, 1.25 x (1 + paddingRate)
// times as many bytes on the wire.

// handshakeBytes is how many bytes of each TCP direction go through the
// ASCII codec.
const handshakeBytes = 64

const (
	sessionLabel = "tsudoku"
	asciiLabel   = "tsudoku ascii"
)

type dir uint8

const (
	up   dir = iota // client to server
	down            // server to client
)

var dirNames = [...]string{up: " up", down: " down"}

func (c *Config) layout() layout {
	if c.LowEntropy {
		return lowEntropy
	}
	return dense
}

// derive returns HMAC-SHA256(K, label || dir || data).
func (c *Config) derive(label string, d dir, data []byte) []byte {
	m := hmac.New(sha256.New, c.Key)
	m.Write([]byte(label + dirNames[d]))
	m.Write(data)
	return m.Sum(nil)
}

func (c *Config) check() error {
	if len(c.Key) == 0 {
		return errors.New("finalmask tsudoku: no key; it is taken from the protocol of the inbound or outbound")
	}
	return nil
}

func (c *Config) WrapConnClient(_ context.Context, conn net.Conn, _ *xnet.Destination, _ *internet.MaskDialer) (net.Conn, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	return newTCPConn(conn, c, up), nil
}

func (c *Config) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	return newTCPConn(conn, c, down), nil
}

func (c *Config) WrapPacketConnClient(_ context.Context, conn net.PacketConn, _ *xnet.Destination, _ *internet.MaskDialer) (net.PacketConn, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	return newUDPConn(conn, c, up), nil
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	return newUDPConn(conn, c, down), nil
}
