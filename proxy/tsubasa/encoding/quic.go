package encoding

import (
	"crypto/cipher"
	"encoding/binary"
	mrand "math/rand/v2"
	"slices"

	"github.com/apernet/quic-go/quicvarint"
)

// The parts of QUIC version 1 that the handshake with the QUIC look needs: long header packets and their
// protection (RFC 9000 and 9001).

const (
	quicVersion = 1

	quicInitial   = 0
	quicEarly     = 1 // 0-RTT
	quicHandshake = 2

	// quicDatagram is the size of the first datagrams of a browser, and also of the answer.
	quicDatagram = 1250

	maxCrypto = 16 << 10 // maximum size of a handshake message
)

var quicSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

// quicKeys protect the packets of one end.
type quicKeys struct {
	aead   cipher.AEAD
	iv     []byte
	header cipher.Block
}

// initialKeys returns the keys for Initial packets, which depend on the client's first destination connection
// ID.
func initialKeys(dcid []byte) (client, server *quicKeys) {
	secret := extract(quicSalt, dcid)
	keys := func(label string) *quicKeys {
		s := expandLabel(secret, label, 32)
		return &quicKeys{
			aead:   newAEAD(expandLabel(s, "quic key", 16)),
			iv:     expandLabel(s, "quic iv", nonceSize),
			header: newBlock(expandLabel(s, "quic hp", 16)),
		}
	}
	return keys("client in"), keys("server in")
}

func expandLabel(secret []byte, label string, size int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(size))
	info = append(append(info, byte(6+len(label))), "tls13 "...)
	return expand(secret, string(append(append(info, label...), 0)), size)
}

func (k *quicKeys) nonce(number uint64) []byte {
	nonce := slices.Clone(k.iv)
	for i := range 8 {
		nonce[nonceSize-1-i] ^= byte(number >> (8 * i))
	}
	return nonce
}

// longPacket is a long header packet inside a datagram.
type longPacket struct {
	kind       byte
	dcid, scid []byte
	number     int // offset of the packet number
	b          []byte
}

// parseLong parses the first packet of a datagram, and returns the rest of the datagram.
func parseLong(b []byte) (p longPacket, rest []byte, ok bool) {
	r := reader{b: b}
	first := byte(r.uint(1))
	version := r.uint(4)
	p.dcid = r.bytes(r.uint(1))
	p.scid = r.bytes(r.uint(1))
	if r.bad || first&0xc0 != 0xc0 || version != quicVersion || len(p.dcid) > 20 || len(p.scid) > 20 {
		return p, nil, false
	}
	p.kind = first >> 4 & 3
	varint := func() uint64 {
		v, n, err := quicvarint.Parse(r.b)
		if err != nil {
			r.bad = true
			return 0
		}
		r.b = r.b[n:]
		return v
	}
	if p.kind == quicInitial {
		r.bytes(varint()) // token
	}
	size := varint()
	if p.kind > quicHandshake || r.bad || size < 4+tagSize || size > uint64(len(r.b)) {
		return p, nil, false
	}
	p.number = len(b) - len(r.b)
	end := p.number + int(size)
	p.b = b[:end]
	return p, b[end:], true
}

// appendLongHeader appends the header of a packet with size bytes of protected content after the packet
// number.
func appendLongHeader(b []byte, kind byte, dcid, scid []byte, numberSize, size int) []byte {
	b = append(b, 0xc0|kind<<4|byte(numberSize-1))
	b = binary.BigEndian.AppendUint32(b, quicVersion)
	b = append(append(b, byte(len(dcid))), dcid...)
	b = append(append(b, byte(len(scid))), scid...)
	if kind == quicInitial {
		b = append(b, 0) // no token
	}
	return binary.BigEndian.AppendUint16(b, 0x4000|uint16(numberSize+size))
}

func longHeaderSize(kind byte, dcid, scid []byte, numberSize int) int {
	n := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 2 + numberSize
	if kind == quicInitial {
		n++
	}
	return n
}

// maskLong applies header protection, or removes it. numberSize is 0 if it has to be read from the header.
func maskLong(block cipher.Block, p *longPacket, numberSize int) int {
	var mask [16]byte
	block.Encrypt(mask[:], p.b[p.number+4:p.number+4+16])
	p.b[0] ^= mask[0] & 0x0f
	if numberSize == 0 {
		numberSize = int(p.b[0]&3) + 1
	}
	for i := range numberSize {
		p.b[p.number+i] ^= mask[1+i]
	}
	return numberSize
}

// seal appends an Initial packet.
func (k *quicKeys) seal(b, dcid, scid []byte, number uint64, numberSize int, frames []byte) []byte {
	start := len(b)
	b = appendLongHeader(b, quicInitial, dcid, scid, numberSize, len(frames)+tagSize)
	at := len(b)
	for i := range numberSize {
		b = append(b, byte(number>>(8*(numberSize-1-i))))
	}
	b = k.aead.Seal(b, k.nonce(number), frames, b[start:])
	maskLong(k.header, &longPacket{number: at - start, b: b[start:]}, numberSize)
	return b
}

// open decrypts an Initial packet in place and returns its frames.
func (k *quicKeys) open(p *longPacket) (number uint64, frames []byte, ok bool) {
	if len(p.b) < p.number+4+16 {
		return 0, nil, false
	}
	size := maskLong(k.header, p, 0)
	for _, b := range p.b[p.number : p.number+size] {
		number = number<<8 | uint64(b)
	}
	sealed := p.b[p.number+size:]
	frames, err := k.aead.Open(sealed[:0], k.nonce(number), sealed, p.b[:p.number+size])
	return number, frames, err == nil
}

// cryptoStream reassembles a handshake message from CRYPTO frames.
type cryptoStream struct {
	b    []byte
	have []bool
}

// add handles the frames of an Initial packet.
func (c *cryptoStream) add(frames []byte) bool {
	for len(frames) > 0 {
		kind := frames[0]
		frames = frames[1:]
		var v [2]uint64
		read := func(n int) bool {
			for i := range n {
				value, size, err := quicvarint.Parse(frames)
				if err != nil {
					return false
				}
				frames = frames[size:]
				v[i&1] = value
			}
			return true
		}
		switch kind {
		case 0, 1: // PADDING, PING
		case 2, 3: // ACK
			if !read(3) {
				return false
			}
			ranges := v[0]
			if ranges > 256 || !read(1+2*int(ranges)) || kind == 3 && !read(3) {
				return false
			}
		case 6: // CRYPTO
			if !read(2) || v[1] > uint64(len(frames)) || v[0]+v[1] > maxCrypto {
				return false
			}
			if end := int(v[0] + v[1]); end > len(c.b) {
				c.b = append(c.b, make([]byte, end-len(c.b))...)
				c.have = append(c.have, make([]bool, end-len(c.have))...)
			}
			copy(c.b[v[0]:], frames[:v[1]])
			for i := range v[1] {
				c.have[v[0]+i] = true
			}
			frames = frames[v[1]:]
		default:
			return false
		}
	}
	return true
}

// message returns the first message once it is complete.
func (c *cryptoStream) message() []byte {
	if len(c.b) < 4 || slices.Contains(c.have[:4], false) {
		return nil
	}
	size := 4 + (int(c.b[1])<<16 | int(c.b[2])<<8 | int(c.b[3]))
	if len(c.b) < size || slices.Contains(c.have[:size], false) {
		return nil
	}
	return c.b[:size]
}

func appendCrypto(b []byte, offset int, data []byte) []byte {
	b = quicvarint.Append(append(b, 6), uint64(offset))
	return append(quicvarint.Append(b, uint64(len(data))), data...)
}

func cryptoSize(offset, size int) int {
	return 1 + quicvarint.Len(uint64(offset)) + quicvarint.Len(uint64(size)) + size
}

// appendAck appends an ACK frame for the given packet numbers.
func appendAck(b []byte, numbers []uint64) []byte {
	numbers = slices.Compact(slices.Sorted(slices.Values(numbers)))
	type span struct{ from, to uint64 }
	var spans []span // in descending order
	for _, n := range slices.Backward(numbers) {
		if len(spans) > 0 && spans[len(spans)-1].from == n+1 {
			spans[len(spans)-1].from = n
		} else {
			spans = append(spans, span{n, n})
		}
	}
	b = quicvarint.Append(append(b, 2), spans[0].to)
	b = quicvarint.Append(b, uint64(mrand.IntN(40))) // ACK delay
	b = quicvarint.Append(b, uint64(len(spans)-1))
	b = quicvarint.Append(b, spans[0].to-spans[0].from)
	for i := 1; i < len(spans); i++ {
		b = quicvarint.Append(b, spans[i-1].from-spans[i].to-2)
		b = quicvarint.Append(b, spans[i].to-spans[i].from)
	}
	return b
}

// cryptoPart is a part of a message.
type cryptoPart struct {
	offset int
	data   []byte
}

// scatter returns size bytes of frames with parts of a message. Like Chrome it splits them further, and adds
// PING frames and PADDING in random places.
func scatter(parts []cryptoPart, size int) []byte {
	used := 0
	for _, p := range parts {
		used += cryptoSize(p.offset, len(p.data))
	}
	for range 2 + mrand.IntN(5) {
		i := mrand.IntN(len(parts))
		p := parts[i]
		if len(p.data) < 2 {
			continue
		}
		at := 1 + mrand.IntN(len(p.data)-1)
		head, tail := cryptoPart{p.offset, p.data[:at]}, cryptoPart{p.offset + at, p.data[at:]}
		more := cryptoSize(head.offset, len(head.data)) + cryptoSize(tail.offset, len(tail.data)) - cryptoSize(p.offset, len(p.data))
		if used+more > size {
			break
		}
		used += more
		parts[i] = head
		parts = append(parts, tail)
	}
	frames := make([][]byte, 0, len(parts)+8)
	for _, p := range parts {
		frames = append(frames, appendCrypto(nil, p.offset, p.data))
	}
	for range min(mrand.IntN(4), size-used) {
		frames = append(frames, []byte{1})
		used++
	}
	for left := size - used; left > 0; {
		n := left
		if left > 1 && len(frames) < 12 {
			n = 1 + mrand.IntN(left)
		}
		frames = append(frames, make([]byte, n))
		left -= n
	}
	mrand.Shuffle(len(frames), func(i, j int) { frames[i], frames[j] = frames[j], frames[i] })
	return slices.Concat(frames...)
}
