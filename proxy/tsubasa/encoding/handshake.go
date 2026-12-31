package encoding

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

const (
	publicKeySize = 32

	// Sizes of handshake messages, without the overhead of a look.
	minHandshake = 128
	maxHandshake = 280

	initHeader     = 4 + publicKeySize + nonceSize
	responseHeader = publicKeySize + nonceSize

	maxSkew = 120 * time.Second
)

const handshakeLabel = "tsubasa-handshake-v1|"

// Handshake fields (section 3.3).
const (
	fieldVersions = 1
	fieldCaps     = 2
	fieldPath     = 3
	fieldHere     = 4
)

// Hello is what an initiator says in its handshake.
type Hello struct {
	minVersion, maxVersion uint8

	Caps Caps

	// Join is set if the handshake opens another path of an existing session (section 8.6).
	Join *Join
}

// Join identifies the path that a handshake opens.
type Join struct {
	Session uint32
	Path    uint8
	Return  bool // it replaces an earlier flow of the path (section 8.7)
}

func appendField(b []byte, kind byte, value ...byte) []byte {
	return append(append(b, kind, byte(len(value))), value...)
}

func appendCaps(b []byte, caps Caps) []byte {
	return appendField(b, fieldCaps, binary.LittleEndian.AppendUint64(nil, uint64(caps))...)
}

func (h *Hello) append(b []byte) []byte {
	b = appendCaps(appendField(b, fieldVersions, h.minVersion, h.maxVersion), h.Caps)
	if j := h.Join; j != nil {
		value := append(binary.BigEndian.AppendUint32(nil, j.Session), j.Path)
		if j.Return {
			value = append(value, 1)
		}
		b = appendField(b, fieldPath, value...)
	}
	return b
}

// handshakeFields are the fields of a handshake message in either direction.
type handshakeFields struct {
	versions []byte
	caps     Caps
	join     *Join
	here     bool
}

func parseHandshakeFields(b []byte) (f handshakeFields, err error) {
	for len(b) > 0 && b[0] != 0 {
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return f, ErrMalformed
		}
		kind, value := b[0], b[2:2+int(b[1])]
		b = b[2+len(value):]
		switch kind {
		case fieldVersions:
			f.versions = value
		case fieldCaps:
			var caps [8]byte
			copy(caps[:], value)
			f.caps = Caps(binary.LittleEndian.Uint64(caps[:]))
		case fieldPath:
			if len(value) < 5 {
				return f, ErrMalformed
			}
			f.join = &Join{
				Session: binary.BigEndian.Uint32(value),
				Path:    value[4],
				Return:  len(value) > 5 && value[5] == 1,
			}
		case fieldHere:
			f.here = len(value) > 0 && value[0] == 1
		}
	}
	return f, nil
}

// openHello decrypts and parses the initiator's message.
func openHello(key, nonce, sealed, ad []byte, now time.Time) (*Hello, error) {
	plain, err := newAEAD(key).Open(nil, nonce, sealed, ad)
	if err != nil {
		return nil, ErrAuth
	}
	if len(plain) < 8 {
		return nil, ErrShort
	}
	if !fresh(plain, now) {
		return nil, ErrStale
	}
	f, err := parseHandshakeFields(plain[8:])
	if err != nil {
		return nil, err
	}
	if len(f.versions) != 2 || f.versions[0] > f.versions[1] {
		return nil, ErrMalformed
	}
	return &Hello{minVersion: f.versions[0], maxVersion: f.versions[1], Caps: f.caps, Join: f.join}, nil
}

func fresh(timestamp []byte, now time.Time) bool {
	at := binary.BigEndian.Uint64(timestamp)
	unix, skew := uint64(now.Unix()), uint64(maxSkew/time.Second)
	return at+skew >= unix && at <= unix+skew
}

// reply is what a responder says in its answer.
type reply struct {
	session  uint32 // zero if it refuses
	versions []byte
	fields   []byte // additional fields
}

func (r *reply) append(b []byte, caps Caps, now time.Time) []byte {
	b = binary.BigEndian.AppendUint64(b, uint64(now.Unix()))
	b = binary.BigEndian.AppendUint32(b, r.session)
	b = appendCaps(appendField(b, fieldVersions, r.versions...), caps)
	return append(b, r.fields...)
}

// openReply decrypts and parses the responder's message.
func openReply(key, nonce, sealed, ad []byte, now time.Time) (session uint32, f handshakeFields, err error) {
	plain, err := newAEAD(key).Open(nil, nonce, sealed, ad)
	if err != nil {
		return 0, f, ErrAuth
	}
	if len(plain) < 12 {
		return 0, f, ErrShort
	}
	if !fresh(plain, now) {
		return 0, f, ErrStale
	}
	if f, err = parseHandshakeFields(plain[12:]); err != nil {
		return 0, f, err
	}
	session = binary.BigEndian.Uint32(plain[8:])
	switch {
	case session == 0 && len(f.versions) == 2:
		return 0, f, errors.New("tsubasa: the server speaks versions ", f.versions[0], " to ", f.versions[1], ", this end ", Version)
	case session == 0 || len(f.versions) != 1 || f.versions[0] != Version:
		return 0, f, ErrMalformed
	}
	return session, f, nil
}

func handshakeSize(least int) int {
	least = max(least, minHandshake)
	return least + mrand.IntN(max(maxHandshake-least, 0)+1)
}

// Initiator is a single handshake attempt of a client (section 3).
type Initiator struct {
	key     *Key
	private *ecdh.PrivateKey
}

func NewInitiator(key *Key) (*Initiator, error) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Initiator{key: key, private: private}, nil
}

// Init returns the handshake-init message. A responder accepts only one per Initiator.
func (i *Initiator) Init(now time.Time) []byte {
	public := i.private.PublicKey().Bytes()
	hello := Hello{minVersion: Version, maxVersion: Version, Caps: i.key.caps}
	plain := hello.append(binary.BigEndian.AppendUint64(nil, uint64(now.Unix())))
	plain = append(plain, make([]byte, handshakeSize(initHeader+len(plain)+tagSize)-initHeader-len(plain)-tagSize)...)

	nonce := randomBytes(nonceSize)
	b := slices.Concat(make([]byte, 4), public, nonce)
	return newAEAD(expand(i.key.psk, handshakeLabel+string(public), keySize)).Seal(b, nonce, plain, public)
}

// Finish handles the answer of a responder. It returns ErrAuth if b is not an answer to this attempt.
func (i *Initiator) Finish(b []byte, now time.Time) (*Session, error) {
	if len(b) < responseHeader+tagSize {
		return nil, ErrShort
	}
	mine, theirs := i.private.PublicKey().Bytes(), b[:publicKeySize]
	key := expand(i.key.psk, handshakeLabel+string(mine)+string(theirs), keySize)
	id, f, err := openReply(key, b[publicKeySize:responseHeader], b[responseHeader:], theirs, now)
	if err != nil {
		return nil, err
	}
	dh, err := agree(i.private, theirs)
	if err != nil {
		return nil, err
	}
	return newSession(i.key, id, true, dh, slices.Concat(mine, theirs, []byte{Version}), f.caps)
}

func agree(private *ecdh.PrivateKey, public []byte) ([]byte, error) {
	peer, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	return private.ECDH(peer)
}

// IsInit reports whether b is a handshake-init message, after unmasking it.
func IsInit(b []byte) bool {
	return len(b) >= minHandshake && binary.BigEndian.Uint32(b) == 0
}

// ReplayCache remembers the handshakes that a responder has accepted, for as long as their timestamps are
// valid.
type ReplayCache struct {
	mu        sync.Mutex
	now, last map[[publicKeySize]byte]struct{}
	since     time.Time
}

// maxAttempts limits the size of a ReplayCache. Only clients that have a key can add to it.
const maxAttempts = 1 << 17

// take records the ephemeral key of an authenticated handshake. It returns false if the key was used before.
func (a *ReplayCache) take(public []byte, now time.Time) bool {
	id := [publicKeySize]byte(public)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.now == nil || now.Sub(a.since) >= 2*maxSkew || len(a.now) >= maxAttempts {
		a.now, a.last, a.since = make(map[[publicKeySize]byte]struct{}), a.now, now
	}
	if _, found := a.now[id]; found {
		return false
	}
	if _, found := a.last[id]; found {
		return false
	}
	a.now[id] = struct{}{}
	return true
}

// Respond handles a handshake-init message. which is the index of the key that authenticates it. An answer may
// have to be sent even if there is an error.
func Respond(keys []*Key, b []byte, attempts *ReplayCache, now time.Time) (answer []byte, session *Session, which int, err error) {
	if !IsInit(b) {
		return nil, nil, 0, ErrMalformed
	}
	theirs, nonce, sealed := b[4:4+publicKeySize], b[4+publicKeySize:initHeader], b[initHeader:]
	var hello *Hello
	err = ErrAuth
	for which = range keys {
		if hello, err = openHello(expand(keys[which].psk, handshakeLabel+string(theirs), keySize), nonce, sealed, theirs, now); err != ErrAuth {
			break
		}
	}
	if err != nil {
		return nil, nil, which, err
	}
	if !attempts.take(theirs, now) {
		return nil, nil, which, ErrReplay
	}
	key := keys[which]
	if err := hello.check(); err != nil {
		if hello.speaks() {
			return nil, nil, which, err
		}
		return respond(key, theirs, randomBytes(publicKeySize), refusal, now), nil, which, err
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, which, err
	}
	dh, err := agree(private, theirs)
	if err != nil {
		return nil, nil, which, err
	}
	mine := private.PublicKey().Bytes()
	id := newSessionID()
	session, err = newSession(key, id, false, dh, slices.Concat(theirs, mine, []byte{Version}), hello.Caps)
	if err != nil {
		return nil, nil, which, err
	}
	return respond(key, theirs, mine, &reply{session: id, versions: []byte{Version}}, now), session, which, nil
}

// refusal says that the ends have no protocol version in common (section 3.4).
var refusal = &reply{versions: []byte{Version, Version}}

func respond(key *Key, theirs, mine []byte, r *reply, now time.Time) []byte {
	plain := r.append(nil, key.caps, now)
	plain = append(plain, make([]byte, handshakeSize(responseHeader+len(plain)+tagSize)-responseHeader-len(plain)-tagSize)...)
	nonce := randomBytes(nonceSize)
	return newAEAD(expand(key.psk, handshakeLabel+string(theirs)+string(mine), keySize)).Seal(slices.Concat(mine, nonce), nonce, plain, mine)
}

func (h *Hello) speaks() bool { return h.minVersion <= Version && Version <= h.maxVersion }

func (h *Hello) check() error {
	if !h.speaks() {
		return errors.New("tsubasa: the client speaks versions ", h.minVersion, " to ", h.maxVersion, ", this end ", Version)
	}
	return checkCaps(h.Caps)
}

func checkCaps(caps Caps) error {
	if missing := Required &^ caps; missing != 0 {
		if missing&CapStreams != 0 {
			return errors.New("tsubasa: the peer does not support streams")
		}
		return errors.New("tsubasa: the peer is older than release 312")
	}
	return nil
}

func newSessionID() uint32 {
	for {
		if id := binary.BigEndian.Uint32(randomBytes(4)); id != 0 {
			return id
		}
	}
}
