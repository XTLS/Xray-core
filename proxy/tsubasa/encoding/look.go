package encoding

import (
	"crypto/cipher"
	"encoding/binary"
	"math/rand/v2"
)

// Look is how the datagrams of a session look to an observer. The client chooses it, and the server answers
// with the same.
type Look uint8

const (
	LookNone   Look = iota // as described in sections 3 and 4
	LookObfs               // no fixed bytes (section 7)
	LookRecord             // like LookObfs, but each datagram starts with the header of a TLS record
	LookQUIC               // the HTTP/3 connection of a browser (section 8)
)

const (
	recordHeader  = 5
	obfsOverhead  = recordHeader + nonceSize
	connectionID  = 8
	quicFixedBits = 0x40
)

// Headroom returns the number of bytes that precede a packet in a datagram.
func (l Look) Headroom(client bool) int {
	switch {
	case l == LookRecord:
		return recordHeader
	case l == LookQUIC && client:
		return 1 + connectionID
	case l == LookQUIC:
		return 1
	}
	return 0
}

// Hide masks a sealed packet in place. b is the packet with Headroom bytes in front.
func (k *Key) Hide(l Look, client bool, b []byte) []byte {
	packet := b[l.Headroom(client):]
	switch l {
	case LookObfs, LookRecord:
		if l == LookRecord {
			putRecordHeader(b)
		}
		k.maskObfs(packet)
	case LookQUIC:
		b[0] = quicFixedBits | byte(rand.IntN(0x20)) // the spin bit is 0, as with a browser
		if client {
			id := k.ConnectionID(binary.BigEndian.Uint32(packet), packet[4]&0x7f)
			copy(b[1:], id[:])
		}
		k.maskQUIC(packet)
	}
	return b
}

// Reveal unmasks a datagram of the other end in place. client tells whether this end is the client. Not every
// foreign datagram is recognized as such, but the session ID that results will be unknown.
func (k *Key) Reveal(l Look, client bool, b []byte) ([]byte, bool) {
	switch l {
	case LookObfs, LookRecord:
		b = behindRecord(b) // the other end may use either one
	case LookQUIC:
		room := l.Headroom(!client)
		if len(b) < room || b[0]&0xc0 != quicFixedBits {
			return nil, false
		}
		b = b[room:]
	}
	if len(b) < PacketOverhead {
		return nil, false
	}
	switch l {
	case LookObfs, LookRecord:
		k.maskObfs(b)
	case LookQUIC:
		k.maskQUIC(b)
	}
	return b, true
}

// Peek returns the ID of the session that a client's datagram belongs to if it was masked with this key.
func (k *Key) Peek(l Look, b []byte) (session uint32, ok bool) {
	var pad [16]byte
	switch l {
	case LookObfs, LookRecord:
		b = behindRecord(b)
	case LookQUIC:
		return k.peekQUIC(b)
	}
	if len(b) < PacketOverhead {
		return 0, false
	}
	if l != LookNone {
		pad = keystream(k.obfs, b[HeaderSize:])
	}
	return binary.BigEndian.Uint32(b) ^ binary.BigEndian.Uint32(pad[:]), true
}

// maskObfs masks or unmasks a packet header. The rest of the packet looks random already (section 7.1).
func (k *Key) maskObfs(packet []byte) {
	pad := keystream(k.obfs, packet[HeaderSize:])
	maskHeader(packet, &pad)
}

// maskQUIC does the same for the QUIC look (section 8.4).
func (k *Key) maskQUIC(packet []byte) {
	var pad [16]byte
	k.mask.Encrypt(pad[:], packet[HeaderSize:HeaderSize+16])
	maskHeader(packet, &pad)
}

func maskHeader(packet []byte, pad *[16]byte) {
	header := binary.BigEndian.Uint64(packet) ^ binary.BigEndian.Uint64(pad[:])
	binary.BigEndian.PutUint64(packet, header)
}

// keystream returns the first block of the AES-CTR keystream for a nonce.
func keystream(block cipher.Block, nonce []byte) (pad [16]byte) {
	copy(pad[:nonceSize], nonce)
	block.Encrypt(pad[:], pad[:])
	return pad
}

// ConnectionID returns the connection ID in the client's packets on a path with the QUIC look, unless the path
// has moved to another flow.
func (k *Key) ConnectionID(session uint32, path uint8) (id [connectionID]byte) {
	var block [16]byte
	binary.BigEndian.PutUint32(block[:], session)
	block[4] = path
	k.cid.Encrypt(block[:], block[:])
	copy(id[:], block[:])
	return id
}

func putRecordHeader(b []byte) {
	b[0], b[1], b[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(b[3:], uint16(len(b)-recordHeader))
}

// IsRecord reports whether b looks like a single TLS record.
func IsRecord(b []byte) bool {
	return len(b) > recordHeader && b[0] == 0x17 && b[1] == 0x03 && b[2] == 0x03 &&
		int(binary.BigEndian.Uint16(b[3:])) == len(b)-recordHeader
}

// behindRecord removes the header of a TLS record, if there is one.
func behindRecord(b []byte) []byte {
	if IsRecord(b) {
		return b[recordHeader:]
	}
	return b
}

// HideHandshake masks a handshake message (section 7).
func (k *Key) HideHandshake(l Look, message []byte) []byte {
	if l != LookObfs && l != LookRecord {
		return message
	}
	b := append(randomBytes(obfsOverhead), message...)
	if l == LookRecord {
		putRecordHeader(b)
	}
	k.xorHandshake(b)
	return b
}

// RevealHandshake unmasks a handshake message in place, for both kinds of obfuscation.
func (k *Key) RevealHandshake(b []byte) ([]byte, bool) {
	if len(b) < obfsOverhead {
		return nil, false
	}
	k.xorHandshake(b)
	return b[obfsOverhead:], true
}

// PeekInit reports whether b is a handshake-init message that was masked with this key.
func (k *Key) PeekInit(b []byte) bool {
	if len(b) < obfsOverhead+minHandshake {
		return false
	}
	pad := keystream(k.obfs, b[recordHeader:])
	return binary.BigEndian.Uint32(b[obfsOverhead:]) == binary.BigEndian.Uint32(pad[:])
}

func (k *Key) xorHandshake(b []byte) {
	var iv [16]byte
	copy(iv[:], b[recordHeader:obfsOverhead])
	cipher.NewCTR(k.obfs, iv[:]).XORKeyStream(b[obfsOverhead:], b[obfsOverhead:])
}
