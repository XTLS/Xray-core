// Package encoding implements the wire format of version 2 of the Tsubasa protocol.
//
// The format is described in https://github.com/AFK-in-RL/tsubasa/blob/v314.03/PROTOCOL.md, which is what
// "section" refers to in the comments here. That document does not specify the stream layer. The packets of
// the stream layer are described in stream.go.
//
// This package does no I/O and has no timers. These are in package tunnel.
package encoding

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/crypto/argon2"
)

// Version is the implemented protocol version.
const Version = 2

// Caps are the capabilities an end announces. A capability is in use on a session if both ends have announced
// it (section 3.3).
type Caps uint64

const (
	CapKEM         Caps = 1 << 0  // post-quantum key exchange
	CapStreams     Caps = 1 << 3  // reliable streams
	CapDatagrams   Caps = 1 << 4  // streams that carry datagrams
	CapFullTally   Caps = 1 << 7  // tallies with more than 32 stripes
	CapSwift       Caps = 1 << 8  // separate stripes for datagrams
	CapShort       Caps = 1 << 15 // short headers, short frames and repairs of whole packets
	CapBrowserKeys Caps = 1 << 16 // a QUIC ClientHello whose X25519 share is a separate key
	CapGuard       Caps = 1 << 17 // repairs among the packets that carry datagrams
	CapDirect      Caps = 1 << 19 // stream datagrams outside the stream layer's packets
	CapProbed      Caps = 1 << 21 // reports that tell which probes have arrived
)

const (
	// Announced are the capabilities that this implementation announces.
	Announced = Required | CapKEM | CapDatagrams | CapFullTally | CapSwift | CapBrowserKeys | CapGuard | CapDirect | CapProbed

	// Required are the capabilities that a peer must announce. All releases since 312 have them. Without
	// CapShort almost everything would have a second form.
	Required = CapStreams | CapShort
)

const (
	keySize   = 32
	nonceSize = 12
	tagSize   = 16

	// TagSize is the size of the authentication tag of a packet.
	TagSize = tagSize
)

var (
	ErrShort     = errors.New("tsubasa: truncated message")
	ErrMalformed = errors.New("tsubasa: malformed message")
	ErrAuth      = errors.New("tsubasa: authentication failed")
	ErrStale     = errors.New("tsubasa: timestamp out of range, check the clocks of both ends")
	ErrReplay    = errors.New("tsubasa: replayed message")
)

// Key is the pre-shared key derived from the password, together with the keys that depend only on it.
type Key struct {
	psk  []byte
	obfs cipher.Block // masks handshakes and headers (section 7)
	mask cipher.Block // masks headers with the QUIC look (section 8.4)
	cid  cipher.Block // derives connection IDs with the QUIC look
	caps Caps         // announced by an end with this key
}

// NewKey derives the key from a password with Argon2id (section 2). That takes 64 MiB of memory and about 0.1
// s.
func NewKey(password string) *Key {
	return newKey(argon2.IDKey([]byte(password), []byte("tsubasa-psk-v1\x00\x00"), 3, 64<<10, 4, keySize))
}

func newKey(psk []byte) *Key {
	obfs := sha256.Sum256(append([]byte("tsubasa-obfs-v1\x00"), psk...))
	return &Key{
		psk:  psk,
		obfs: newBlock(obfs[:]),
		mask: newBlock(expand(psk, "tsubasa quic data hp v1", keySize)[:16]),
		cid:  newBlock(expand(psk, "tsubasa quic data cid v1", keySize)[:16]),
		caps: Announced,
	}
}

// Without returns the same key for an end that does not announce some capabilities, like older releases.
func (k *Key) Without(caps Caps) *Key {
	other := *k
	other.caps &^= caps
	return &other
}

func newBlock(key []byte) cipher.Block {
	return common.Must2(aes.NewCipher(key))
}

func newAEAD(key []byte) cipher.AEAD {
	return common.Must2(cipher.NewGCM(newBlock(key)))
}

func expand(prk []byte, info string, size int) []byte {
	return common.Must2(hkdf.Expand(sha256.New, prk, info, size))
}

func extract(salt, secret []byte) []byte {
	return common.Must2(hkdf.Extract(sha256.New, secret, salt))
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	common.Must2(rand.Read(b))
	return b
}

// reader parses a message. If the message is too short it sets bad and returns zeros.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) varint() uint64 {
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.bad = true
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) bytes(n uint64) []byte {
	if n > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	b := r.b[:n]
	r.b = r.b[n:]
	return b
}

func (r *reader) uint(size int) (v uint64) {
	for _, b := range r.bytes(uint64(size)) {
		v = v<<8 | uint64(b)
	}
	return v
}
