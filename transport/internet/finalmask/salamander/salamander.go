package salamander

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"sync"

	"golang.org/x/crypto/blake2b"
)

const (
	smPSKMinLen = 4
	smSaltLen   = 8
	smKeyLen    = blake2b.Size256

	// smStackKeyInputLen fits BLAKE2b's 128-byte block size so typical PSKs
	// (<= 120 bytes) hash without heap allocation or mutex contention.
	smStackKeyInputLen = 128
)

var ErrPSKTooShort = fmt.Errorf("PSK must be at least %d bytes", smPSKMinLen)

// SalamanderObfuscator is an obfuscator that obfuscates each packet with
// the BLAKE2b-256 hash of a pre-shared key combined with a random salt.
// Packet format: [8-byte salt][payload]
type SalamanderObfuscator struct {
	PSK []byte

	// keyInputPool is only used when len(PSK)+smSaltLen > smStackKeyInputLen.
	keyInputPool *sync.Pool
}

func NewSalamanderObfuscator(psk []byte) (*SalamanderObfuscator, error) {
	if len(psk) < smPSKMinLen {
		return nil, ErrPSKTooShort
	}
	pskCopy := append([]byte(nil), psk...)
	ob := &SalamanderObfuscator{
		PSK: pskCopy,
	}
	if len(pskCopy)+smSaltLen > smStackKeyInputLen {
		n := len(pskCopy) + smSaltLen
		ob.keyInputPool = &sync.Pool{
			New: func() any {
				b := make([]byte, n)
				copy(b, pskCopy)
				return &b
			},
		}
	}
	return ob, nil
}

func (o *SalamanderObfuscator) Obfuscate(in, out []byte) int {
	outLen := len(in) + smSaltLen
	if len(out) < outLen {
		return 0
	}
	binary.LittleEndian.PutUint64(out[:smSaltLen], rand.Uint64())
	key := o.key(out[:smSaltLen])
	xorKey32(out[smSaltLen:outLen], in, &key)
	return outLen
}

func (o *SalamanderObfuscator) Deobfuscate(in, out []byte) int {
	outLen := len(in) - smSaltLen
	if outLen <= 0 || len(out) < outLen {
		return 0
	}
	key := o.key(in[:smSaltLen])
	xorKey32(out[:outLen], in[smSaltLen:], &key)
	return outLen
}

func (o *SalamanderObfuscator) key(salt []byte) [smKeyLen]byte {
	n := len(o.PSK) + smSaltLen
	if n <= smStackKeyInputLen {
		var buf [smStackKeyInputLen]byte
		copy(buf[:], o.PSK)
		copy(buf[len(o.PSK):n], salt[:smSaltLen])
		return blake2b.Sum256(buf[:n])
	}
	bp := o.keyInputPool.Get().(*[]byte)
	b := *bp
	copy(b[len(o.PSK):], salt[:smSaltLen])
	sum := blake2b.Sum256(b)
	o.keyInputPool.Put(bp)
	return sum
}

func xorKey32(dst, src []byte, key *[smKeyLen]byte) {
	k0 := binary.LittleEndian.Uint64(key[0:8])
	k1 := binary.LittleEndian.Uint64(key[8:16])
	k2 := binary.LittleEndian.Uint64(key[16:24])
	k3 := binary.LittleEndian.Uint64(key[24:32])

	i := 0
	for ; i+32 <= len(src); i += 32 {
		s := src[i : i+32]
		d := dst[i : i+32]
		binary.LittleEndian.PutUint64(d[0:8], binary.LittleEndian.Uint64(s[0:8])^k0)
		binary.LittleEndian.PutUint64(d[8:16], binary.LittleEndian.Uint64(s[8:16])^k1)
		binary.LittleEndian.PutUint64(d[16:24], binary.LittleEndian.Uint64(s[16:24])^k2)
		binary.LittleEndian.PutUint64(d[24:32], binary.LittleEndian.Uint64(s[24:32])^k3)
	}
	if i+8 <= len(src) {
		binary.LittleEndian.PutUint64(dst[i:i+8], binary.LittleEndian.Uint64(src[i:i+8])^k0)
		i += 8
	}
	if i+8 <= len(src) {
		binary.LittleEndian.PutUint64(dst[i:i+8], binary.LittleEndian.Uint64(src[i:i+8])^k1)
		i += 8
	}
	if i+8 <= len(src) {
		binary.LittleEndian.PutUint64(dst[i:i+8], binary.LittleEndian.Uint64(src[i:i+8])^k2)
		i += 8
	}
	for ; i < len(src); i++ {
		dst[i] = src[i] ^ key[i&(smKeyLen-1)]
	}
}
