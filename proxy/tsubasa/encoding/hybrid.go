package encoding

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	mrand "math/rand/v2"
	"slices"
	"time"
)

// The handshake with the QUIC look (section 8). It takes one round trip, and includes the post-quantum
// exchange: the key share of a browser's ClientHello has room for an ML-KEM-768 and an X25519 key. The
// encrypted part of the handshake is in the place of the payload of an encrypted ClientHello (ECH).

const (
	hybridInitLabel  = handshakeLabel + "tsubasa-hybrid-v1|init|"
	hybridReplyLabel = handshakeLabel + "tsubasa-hybrid-v1|reply|"

	// helloTail is how many bytes from the end of its hello a server repeats after its reply.
	helloTail = 64

	hybridShareSize = mlkem.EncapsulationKeySize768 + publicKeySize
	hybridReplySize = mlkem.CiphertextSize768 + publicKeySize
)

// newHybridSession derives a session from a handshake that included the post-quantum exchange (section 8.1).
func newHybridSession(key *Key, id uint32, initiator bool, dh, transcript, shared, kemKey, ciphertext []byte, peer Caps) (*Session, error) {
	s, err := newSession(key, id, initiator, dh, transcript, peer|CapKEM)
	if err != nil {
		return nil, err
	}
	s.upgrade(shared, sha256.Sum256(slices.Concat([]byte("tsubasa-hybrid-v1|"), kemKey, ciphertext)))
	s.phases[0] = nil
	return s, nil
}

// handshakeMask returns the keys that mask the headers of the server's Handshake packets. Real QUIC derives
// them from the TLS handshake.
func handshakeMask(key *Key, clientKey, serverKey []byte) *quicKeys {
	return &quicKeys{header: newBlock(expand(key.psk, "tsubasa handshake hp|"+string(clientKey)+string(serverKey), 16))}
}

func maskTail(key *Key, clientKey, hello []byte) []byte {
	tail := expand(key.psk, "tsubasa hello tail|"+string(clientKey), helloTail)
	for i, b := range hello[len(hello)-helloTail:] {
		tail[i] ^= b
	}
	return tail
}

// LookInitiator is the handshake of a client with the QUIC look.
type LookInitiator struct {
	key     *Key
	private *ecdh.PrivateKey
	kem     *mlkem.DecapsulationKey768

	hello  []byte
	first  int // how many bytes of the hello are at the start of the first packet
	dcid   []byte
	client *quicKeys
	server *quicKeys
	next   uint64

	answer  cryptoStream
	came    []uint64
	replies [][]byte
	peer    []byte // connection ID of the server
}

func NewLookInitiator(key *Key, serverName string, now time.Time) (*LookInitiator, error) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	// A browser has a separate key in its X25519 share, and another one in the ECH extension. They are not
	// used.
	var decoys [2][]byte
	for i := range decoys {
		decoy, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		decoys[i] = decoy.PublicKey().Bytes()
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	i := &LookInitiator{key: key, private: private, kem: kem, first: 55 + mrand.IntN(32), dcid: randomBytes(8)}
	i.client, i.server = initialKeys(i.dcid)

	public, encapsulation := private.PublicKey().Bytes(), kem.EncapsulationKey().Bytes()
	hello := Hello{minVersion: Version, maxVersion: Version, Caps: key.caps}
	plain := make([]byte, echSizes[mrand.IntN(len(echSizes))]-nonceSize-tagSize)
	copy(plain, hello.append(binary.BigEndian.AppendUint64(nil, uint64(now.Unix()))))
	nonce := randomBytes(nonceSize)
	sealed := newAEAD(expand(key.psk, hybridInitLabel+string(public), keySize)).Seal(nonce, nonce, plain, slices.Concat(public, encapsulation))
	i.hello = buildClientHello(serverName, slices.Concat(encapsulation, public), decoys[0], decoys[1], sealed)
	return i, nil
}

// Flight returns the datagrams with the hello. It is called again for each retry, which uses new packet
// numbers.
func (i *LookInitiator) Flight() [][]byte {
	half := (len(i.hello) + 1) / 2
	end := i.first + len(i.hello) - half
	flight := [][]cryptoPart{
		{{0, i.hello[:i.first]}, {end, i.hello[end:]}},
		{{i.first, i.hello[i.first:end]}},
	}
	var datagrams [][]byte
	for _, parts := range flight {
		numberSize := 1
		if i.next == 1 {
			numberSize = 2 // like Chrome
		}
		room := quicDatagram - longHeaderSize(quicInitial, i.dcid, nil, numberSize) - tagSize
		datagrams = append(datagrams, i.client.seal(nil, i.dcid, nil, i.next, numberSize, scatter(parts, room)))
		i.next++
	}
	return datagrams
}

// Receive handles a datagram from the server. It returns a session once enough of the answer has arrived.
// Anything that is not part of a genuine answer is ignored, because anybody can send datagrams to the client.
func (i *LookInitiator) Receive(b []byte, now time.Time) (*Session, error) {
	b = bytes.Clone(b)
	for len(b) > 0 {
		p, rest, ok := parseLong(b)
		if !ok {
			break
		}
		b = rest
		switch {
		case p.kind == quicInitial && len(i.came) < 32:
			if number, frames, ok := i.server.open(&p); ok && i.answer.add(frames) {
				i.came, i.peer = append(i.came, number), p.scid
			}
		case p.kind == quicHandshake && len(i.replies) < 16:
			i.replies = append(i.replies, p.b)
		}
	}
	hello := i.answer.message()
	if hello == nil {
		return nil, nil
	}
	share, ok := parseServerHello(hello)
	if !ok || len(share) != hybridReplySize {
		i.answer, i.replies = cryptoStream{}, nil // not from the server, whose answer may still arrive
		return nil, nil
	}
	for _, b := range i.replies {
		s, err := i.finish(bytes.Clone(b), share[:mlkem.CiphertextSize768], share[mlkem.CiphertextSize768:], now)
		if s != nil || err != nil && err != ErrAuth {
			return s, err
		}
	}
	return nil, nil
}

func (i *LookInitiator) finish(b, ciphertext, theirs []byte, now time.Time) (*Session, error) {
	mine := i.private.PublicKey().Bytes()
	p, _, ok := parseLong(b)
	if !ok || len(b) < p.number+4+nonceSize+tagSize+helloTail {
		return nil, ErrAuth
	}
	maskLong(handshakeMask(i.key, mine, theirs).header, &p, 4)
	reply := b[p.number+4:]
	id, f, err := openReply(expand(i.key.psk, hybridReplyLabel+string(mine)+string(theirs), keySize),
		reply[:nonceSize], reply[nonceSize:len(reply)-helloTail], slices.Concat(theirs, ciphertext), now)
	if err != nil {
		return nil, err
	}
	dh, err := agree(i.private, theirs)
	if err != nil {
		return nil, err
	}
	shared, err := i.kem.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	return newHybridSession(i.key, id, true, dh, slices.Concat(mine, theirs, []byte{Version}), shared,
		i.kem.EncapsulationKey().Bytes(), ciphertext, f.caps)
}

// Finish returns the datagrams with which a browser finishes its handshake. The server ignores them.
func (i *LookInitiator) Finish() [][]byte {
	room := quicDatagram - longHeaderSize(quicInitial, i.peer, nil, 1) - tagSize
	ack := appendAck(nil, i.came)
	ack = append(ack, make([]byte, max(room-len(ack), 0))...)
	datagrams := [][]byte{i.client.seal(nil, i.peer, nil, i.next, 1, ack)}
	for _, size := range [...]int{39, 73} { // like an ACK and a Finished
		content := size - longHeaderSize(quicHandshake, i.peer, nil, 1)
		b := appendLongHeader(nil, quicHandshake, i.peer, nil, 1, content)
		b = append(b, randomBytes(1+content)...)
		b[0] = b[0]&0xf0 | byte(mrand.IntN(16)) // as if it was masked
		datagrams = append(datagrams, b)
	}
	return datagrams
}

// LookFlight collects the first flight of a QUIC client, which may or may not be a user.
type LookFlight struct {
	scid    []byte
	client  *quicKeys
	server  *quicKeys
	hello   cryptoStream
	numbers []uint64
	next    uint64
}

// LookOpening is an authenticated hello.
type LookOpening struct {
	*Hello
	ServerName string

	key    *Key
	hello  clientHello
	public []byte
	kemKey []byte
}

// IsLong reports whether a datagram starts with a long header packet of QUIC version 1.
func IsLong(b []byte) bool {
	_, _, ok := parseLong(b)
	return ok
}

// FlightID returns an ID for the flight of a datagram that starts with an Initial packet.
func FlightID(b []byte) (id string, ok bool) {
	p, _, ok := parseLong(b)
	return string(p.dcid), ok && p.kind == quicInitial && len(p.dcid) >= 8
}

// NewLookFlight returns an empty flight with the given ID.
func NewLookFlight(id string) *LookFlight {
	f := &LookFlight{}
	f.client, f.server = initialKeys([]byte(id))
	return f
}

// Add adds a datagram, which it does not modify.
func (f *LookFlight) Add(b []byte) {
	b = bytes.Clone(b)
	for len(b) > 0 {
		p, rest, ok := parseLong(b)
		if !ok {
			return
		}
		b = rest
		if p.kind != quicInitial || len(f.numbers) >= 64 {
			continue
		}
		if number, frames, ok := f.client.open(&p); ok && f.hello.add(frames) {
			f.numbers, f.scid = append(f.numbers, number), p.scid
		}
	}
}

// Open authenticates the hello. It returns nil without an error while the hello is incomplete, and ErrAuth if
// it does not come from a user. which is the index of the key of the user. It must not be called again after
// it has succeeded or failed.
func (f *LookFlight) Open(keys []*Key, attempts *ReplayCache, now time.Time) (o *LookOpening, which int, err error) {
	message := f.hello.message()
	if message == nil {
		return nil, 0, nil
	}
	h, ok := parseClientHello(message)
	if !ok || len(h.hybrid) != hybridShareSize || !slices.Contains(echSizes[:], len(h.payload)) {
		return nil, 0, ErrAuth
	}
	o = &LookOpening{
		ServerName: h.serverName, hello: h,
		public: h.hybrid[mlkem.EncapsulationKeySize768:], kemKey: h.hybrid[:mlkem.EncapsulationKeySize768],
	}
	err = ErrAuth
	for which = range keys {
		key := expand(keys[which].psk, hybridInitLabel+string(o.public), keySize)
		if o.Hello, err = openHello(key, h.payload[:nonceSize], h.payload[nonceSize:], slices.Concat(o.public, o.kemKey), now); err != ErrAuth {
			break
		}
	}
	if err != nil {
		return nil, 0, err
	}
	if !attempts.take(o.public, now) {
		return nil, 0, ErrReplay
	}
	if err := o.check(); err != nil {
		return nil, 0, err
	}
	o.key = keys[which]
	return o, which, nil
}

// Answer creates the session for an opened flight, and the datagrams to answer with. If the hello is for
// another path of an existing session it returns no new session. known tells whether that session exists.
func (f *LookFlight) Answer(o *LookOpening, known bool, now time.Time) (datagrams [][]byte, session *Session, err error) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	dh, err := agree(private, o.public)
	if err != nil {
		return nil, nil, err
	}
	encapsulation, err := mlkem.NewEncapsulationKey768(o.kemKey)
	if err != nil {
		return nil, nil, err
	}
	shared, ciphertext := encapsulation.Encapsulate()
	mine := private.PublicKey().Bytes()
	id := newSessionID()
	r := &reply{session: id, versions: []byte{Version}}
	cid := o.key.ConnectionID(id, 0)
	if j := o.Join; j != nil {
		cid = o.key.ConnectionID(j.Session, j.Path)
		if j.Return {
			cid = o.ReturnID()
			here := byte(0)
			if known {
				here = 1
			}
			r.fields = appendField(nil, fieldHere, here)
		}
	} else if session, err = newHybridSession(o.key, id, false, dh, slices.Concat(o.public, mine, []byte{Version}), shared,
		o.kemKey, ciphertext, o.Caps); err != nil {
		return nil, nil, err
	}

	hello := buildServerHello(&o.hello, slices.Concat(ciphertext, mine))
	frames := appendCrypto(appendAck(nil, f.numbers), 0, hello)
	handshakeHeader := longHeaderSize(quicHandshake, f.scid, cid[:], 4)
	first, second := quicDatagram, quicDatagram
	if o.hello.ticket {
		// With a session ticket a site does not send its certificate, so its answer is shorter.
		second = 230 + mrand.IntN(36)
		first = max(quicDatagram-second, longHeaderSize(quicInitial, f.scid, cid[:], 1)+len(frames)+tagSize)
	}
	frames = append(frames, make([]byte, max(first-longHeaderSize(quicInitial, f.scid, cid[:], 1)-tagSize-len(frames), 0))...)
	initial := f.server.seal(nil, f.scid, cid[:], f.next, 1, frames)
	f.next++

	plain := make([]byte, second-handshakeHeader-nonceSize-tagSize-helloTail)
	copy(plain, r.append(nil, o.key.caps, now))
	nonce := randomBytes(nonceSize)
	body := newAEAD(expand(o.key.psk, hybridReplyLabel+string(o.public)+string(mine), keySize)).Seal(nonce, nonce, plain, slices.Concat(mine, ciphertext))
	body = append(body, maskTail(o.key, o.public, hello)...)
	handshake := appendLongHeader(nil, quicHandshake, f.scid, cid[:], 4, len(body))
	number := len(handshake)
	handshake = append(append(handshake, 0, 0, 0, 0), body...)
	maskLong(handshakeMask(o.key, o.public, mine).header, &longPacket{number: number, b: handshake}, 4)

	if len(initial)+len(handshake) <= quicDatagram {
		return [][]byte{append(initial, handshake...)}, session, nil
	}
	return [][]byte{initial, handshake}, session, nil
}

// ReturnID returns the connection ID for a path that has moved to this flow (section 8.4).
func (o *LookOpening) ReturnID() (id [connectionID]byte) {
	flow := expand(o.key.psk, "tsubasa quic flow|"+string(o.public), 4)
	return o.key.returnID(o.Join.Session, o.Join.Path, flow)
}

func (k *Key) returnID(session uint32, path uint8, flow []byte) (id [connectionID]byte) {
	var block [16]byte
	binary.BigEndian.PutUint32(block[:], session)
	block[4], block[5] = path, 1
	copy(block[6:], flow)
	k.cid.Encrypt(block[:], block[:])
	copy(id[copy(id[:], flow):], block[:])
	return id
}

// Early returns the session packets that follow a hello in the same datagram, like 0-RTT packets (section
// 8.7).
func Early(b []byte) (packets [][]byte) {
	for len(b) > 0 {
		p, rest, ok := parseLong(b)
		if !ok {
			return packets
		}
		if b = rest; p.kind == quicEarly && len(p.b)-p.number >= PacketOverhead {
			packets = append(packets, p.b[p.number:])
		}
	}
	return packets
}

// RevealEarly unmasks a packet returned by Early in place.
func (k *Key) RevealEarly(packet []byte) (session uint32) {
	k.maskQUIC(packet)
	return binary.BigEndian.Uint32(packet)
}

// peekQUIC implements Peek for the QUIC look. The connection ID has to match the session and the path.
func (k *Key) peekQUIC(b []byte) (session uint32, ok bool) {
	const at = 1 + connectionID
	if len(b) < at+PacketOverhead || b[0]&0xc0 != quicFixedBits {
		return 0, false
	}
	var pad [16]byte
	k.mask.Encrypt(pad[:], b[at+HeaderSize:at+HeaderSize+16])
	session = binary.BigEndian.Uint32(b[at:]) ^ binary.BigEndian.Uint32(pad[:])
	path := (b[at+4] ^ pad[4]) & 0x7f
	id := [connectionID]byte(b[1:])
	return session, id == k.ConnectionID(session, path) || id == k.returnID(session, path, id[:4])
}

// ServerName returns the server name in the hello, if that is complete.
func (f *LookFlight) ServerName() string {
	h, _ := parseClientHello(f.hello.message())
	return h.serverName
}

// Destination returns the destination connection ID of a long header packet, and Source the source connection
// ID.
func Destination(b []byte) (id string, ok bool) {
	p, _, ok := parseLong(b)
	return string(p.dcid), ok
}

func Source(b []byte) (id string, ok bool) {
	p, _, ok := parseLong(b)
	return string(p.scid), ok
}

// IsOtherQUIC reports whether a datagram looks like the first one of a connection with another version of QUIC
// (RFC 8999, section 5.1). A real site would answer it with a Version Negotiation packet.
func IsOtherQUIC(b []byte) bool {
	r := reader{b: b}
	long, version := r.uint(1)&0x80 != 0, r.uint(4)
	to := r.uint(1)
	r.bytes(to)
	from := r.uint(1)
	r.bytes(from)
	return !r.bad && long && len(b) >= 1200 && version != 0 && version != quicVersion && to >= 8 && to <= 20 && from <= 20
}

// HasHandshakePacket reports whether a datagram contains a Handshake packet. To send one, a client needs the
// answer of the server.
func HasHandshakePacket(b []byte) bool {
	for len(b) > 0 {
		p, rest, ok := parseLong(b)
		if !ok {
			return false
		}
		if p.kind == quicHandshake {
			return true
		}
		b = rest
	}
	return false
}

// HasDestination reports whether a packet with a long or a short header has the given destination connection
// ID.
func HasDestination(b []byte, id string) bool {
	if len(b) > 0 && b[0]&0x80 == 0 {
		return len(b) > len(id) && string(b[1:1+len(id)]) == id
	}
	to, ok := Destination(b)
	return ok && to == id
}
