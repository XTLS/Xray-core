package xmc

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
	"unicode/utf16"
)

const (
	yggdrasilVerifyTimeout = 10 * time.Second
	// The client sends its join request right after the encryption response,
	// so the session is usually registered within a few milliseconds. Poll
	// quickly at first and back off to yggdrasilVerifyMaxPoll while it is
	// still missing, instead of making every login wait a fixed interval.
	yggdrasilVerifyFirstPoll = 10 * time.Millisecond
	yggdrasilVerifyMaxPoll   = 200 * time.Millisecond
	// maxPlayerNameLength is vanilla's Login Start limit (readUtf(16)).
	maxPlayerNameLength = 16
)

var (
	errYggdrasilNotJoined = errors.New("player did not join the minecraft session")
	// errYggdrasilProfileMismatch is the API answering with somebody other than
	// the client that is logging in. Vanilla's session server cannot return a
	// profile that does not match the request, so this is a verification
	// failure (unverified_username), not an outage (authservers_down).
	errYggdrasilProfileMismatch = errors.New("yggdrasil profile does not match the login")
)

// serverSessionID is the connection session id that Login Finished carries from
// 26.2 on. Vanilla generates it once per server rather than per connection, so
// one value for the process has the same shape.
var serverSessionID = sync.OnceValues(func() (UUID, error) {
	var sessionID UUID
	if _, err := rand.Read(sessionID[:]); err != nil {
		return UUID{}, fmt.Errorf("generate session id: %w", err)
	}
	return sessionID, nil
})

type serverState int

var (
	serverStateHandshake serverState = 1
	serverStateProxy     serverState = 3
)

type serverConn struct {
	reader io.Reader
	writer io.Writer
	c      net.Conn

	state serverState

	// protocol is the row selected from the client's handshake. Both ends have
	// to use the same ids, and the client is the side that names the version.
	protocol protocolVersion

	handshakeLock sync.Mutex
	lifecycleMu   sync.Mutex
	closed        bool
	// loginHeard is set once the first login packet arrived: after that a
	// timeout is vanilla's slow_login, before it a timeout is a silent close.
	loginHeard bool
	// handshakeWindow overrides serverHandshakeTimeout; tests shorten it so the
	// timeout paths do not take half a minute.
	handshakeWindow time.Duration
	profiles        []loginProfile
	password        string
	rsaPrivateKey   *rsa.PrivateKey
	rsaPublicKey    []byte
	dataChannel     string
	paddingChannel  string
	yggdrasil       *yggdrasilVerifier
	// yggdrasilAllow is the optional UUID allow list from the configuration: nil
	// or empty keeps the API open, non-empty is a strict whitelist.
	yggdrasilAllow  map[UUID]string
	paddingSchedule []paddingTurn
	packet          *tickStream
	deadlines       *connectionDeadlines

	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once
}

func (c *serverConn) handshake() error {
	c.handshakeLock.Lock()
	defer c.handshakeLock.Unlock()

	if c.state != serverStateHandshake {
		return nil
	}

	if err := c.deadlines.beginHandshake(c.loginWindow()); err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}
	defer func() { _ = c.deadlines.endHandshake() }()

	// A server list ping from before 1.7 opens with 0xFE, which no frame length
	// of this protocol can be. Vanilla answers it from a pipeline handler that
	// runs ahead of the frame decoder, so the mask looks at the first byte and
	// answers the same way instead of failing to decode a frame.
	if handled, legacyErr := c.answerLegacyPing(); handled {
		return legacyErr
	}

	var (
		protocolNumber Varint
		serverAddress  String
		serverPort     UnsignedShort
		nextState      Varint
	)

	// handshake packet

	pkt, err := readPacket(c.reader)
	if err != nil {
		return fmt.Errorf("read handshake packet: %w", err)
	}

	if pkt.packetID != handshakeServerboundIntention {
		return fmt.Errorf("bad handshake packet id")
	}

	err = pkt.readFields(&protocolNumber, &serverAddress, &serverPort, &nextState)
	if err != nil {
		return fmt.Errorf("read handshake packet: %w", err)
	}

	switch nextState {
	case 1:
		return c.status()

	case 2, 3:

		// Login. A vanilla server starts the login protocol, checks the version
		// against the one it presents, and only then reads Login Start; TRANSFER
		// shares the login but is only accepted when the server allows
		// transfers, which the mask does not.
		if nextState == 3 {
			_ = writePacket(c.writer, c.protocol.login.clientboundLoginDisconnect, new(String(disconnectTransfersDisabled)))
			return fmt.Errorf("transfers are disabled")
		}

		// One mask is one vanilla release at a time: it reports c.protocol in
		// its status and speaks exactly that row, so a client that names any
		// other protocol version gets the Login Disconnect the real release
		// would send. Answering the whole table here would let a probe see a
		// server claim 26.3 and still log in a client that asked for 1.21.1.
		protocol, known := protocolVersionByNumber(protocolNumber)
		if !known || protocol != c.protocol {
			reason := String(loginRejectReason(c.protocol, protocolNumber))
			_ = writePacket(c.writer, c.protocol.login.clientboundLoginDisconnect, &reason)
			return fmt.Errorf("unsupported protocol version: %d (server presents %d)", protocolNumber, c.protocol.number)
		}

		if err = c.login(); err != nil {
			return err
		}
		return nil

	default:
		return fmt.Errorf("bad handshake packet: bad next state: %d", nextState)
	}
}

// loginWindow is the budget of the pre-login phase: vanilla's 30 s, or the test
// override.
func (c *serverConn) loginWindow() time.Duration {
	if c.handshakeWindow > 0 {
		return c.handshakeWindow
	}
	return serverHandshakeTimeout
}

// status runs the status state the way vanilla's ServerStatusPacketListenerImpl
// does: the first Status Request is answered once, a second one closes the
// connection without an answer, and a Ping is answered with its own payload and
// then closes. A client that asks twice gets one response, and a client that
// pings without asking first still gets its Pong.
func (c *serverConn) status() error {
	responded := false
	for {
		pkt, err := readPacket(c.reader)
		if err != nil {
			return fmt.Errorf("read status packet: %w", err)
		}

		switch pkt.packetID {
		case statusServerboundRequest:
			if responded {
				return fmt.Errorf("duplicate status request")
			}
			responded = true
			if err = writePacket(c.writer, statusClientboundResponse, new(String(statusResponse(c.protocol)))); err != nil {
				return fmt.Errorf("write status response: %w", err)
			}

		case statusServerboundPing:
			var payload Long
			if err = pkt.readFields(&payload); err != nil {
				return fmt.Errorf("read ping packet: %w", err)
			}
			if err = writePacket(c.writer, statusClientboundPong, &payload); err != nil {
				return fmt.Errorf("write ping response: %w", err)
			}
			return fmt.Errorf("ping")

		default:
			return fmt.Errorf("bad status packet id: %d", pkt.packetID)
		}
	}
}

// legacyPingPrefix is the first byte of the pre-1.7 server list ping, which a
// vanilla server answers from a pipeline handler that runs ahead of the frame
// decoder.
const (
	legacyPingPrefix     = 0xFE
	legacyPingVersionOne = 0x01
	// legacyPingProtocolVersion is the constant vanilla reports in the extended
	// legacy ping. It is not a real network version: the format predates them.
	legacyPingProtocolVersion = 127
	// legacyCustomPayloadPacket and legacyPingHost are the 1.6 ping's plugin
	// message; vanilla only answers a 1.6-shaped ping when the payload is valid.
	legacyCustomPayloadPacket = 250
	legacyPingHostChannel     = "MC|PingHost"
	legacyPingMinProtocol     = 73
)

// answerLegacyPing answers a pre-1.7 server list ping. handled is false when
// the connection did not open with the legacy prefix, or when the bytes are not
// a ping vanilla would answer; the caller then carries on with the frame
// decoder, which is exactly where vanilla lets an invalid legacy packet fall.
func (c *serverConn) answerLegacyPing() (handled bool, err error) {
	reader, ok := c.reader.(*bufio.Reader)
	if !ok {
		return false, nil
	}

	// Peek blocks until at least one byte arrives, exactly like the handshake
	// read that would follow, so a silent connection still times out here.
	if _, err := reader.Peek(1); err != nil {
		return false, nil
	}

	buffered := reader.Buffered()
	data, err := reader.Peek(buffered)
	if err != nil {
		return false, nil
	}

	consumed, body, ok := legacyResponse(data, c.protocol)
	if !ok {
		return false, nil
	}
	if _, err := reader.Discard(consumed); err != nil {
		return true, fmt.Errorf("read legacy ping: %w", err)
	}
	if err := writeLegacyKick(c.writer, body); err != nil {
		return true, fmt.Errorf("write legacy ping response: %w", err)
	}
	return true, fmt.Errorf("legacy ping")
}

// legacyResponse parses the bytes vanilla's LegacyQueryHandler looks at and
// returns how many of them the answer consumed. A lone prefix is the pre-1.3
// ping, prefix plus version byte is the 1.4-1.5 ping (no payload), and a 1.6
// ping carries the custom payload vanilla validates before answering.
func legacyResponse(data []byte, server protocolVersion) (consumed int, body string, ok bool) {
	if len(data) < 1 || data[0] != legacyPingPrefix {
		return 0, "", false
	}

	const motd, online, maxPlayers = "A Minecraft Server", 0, 20
	version0 := fmt.Sprintf("%s§%d§%d", motd, online, maxPlayers)
	version1 := fmt.Sprintf("§1\x00%d\x00%s\x00%s\x00%d\x00%d", legacyPingProtocolVersion, server.name, motd, online, maxPlayers)

	if len(data) == 1 {
		return 1, version0, true
	}
	if data[1] != legacyPingVersionOne {
		return 0, "", false
	}
	if len(data) == 2 {
		return 2, version1, true
	}
	if !validLegacyCustomPayload(data[2:]) {
		return 0, "", false
	}
	return len(data), version1, true
}

// validLegacyCustomPayload mirrors LegacyQueryHandler.readCustomPayloadPacket:
// the 1.6 ping carries a plugin message on MC|PingHost whose payload declares
// the remaining bytes, a protocol version at least 73, the host and the port.
func validLegacyCustomPayload(data []byte) bool {
	offset := 0
	readByte := func() (byte, bool) {
		if offset >= len(data) {
			return 0, false
		}
		b := data[offset]
		offset++
		return b, true
	}
	readShort := func() (int, bool) {
		hi, ok := readByte()
		if !ok {
			return 0, false
		}
		lo, ok := readByte()
		if !ok {
			return 0, false
		}
		return int(hi)<<8 | int(lo), true
	}
	readInt := func() (int, bool) {
		v := 0
		for range 4 {
			b, ok := readByte()
			if !ok {
				return 0, false
			}
			v = v<<8 | int(b)
		}
		return v, true
	}
	readLegacyString := func() (string, bool) {
		charCount, ok := readShort()
		if !ok || charCount < 0 || offset+charCount*2 > len(data) {
			return "", false
		}
		units := make([]uint16, charCount)
		for i := range units {
			hi := data[offset+2*i]
			lo := data[offset+2*i+1]
			units[i] = uint16(hi)<<8 | uint16(lo)
		}
		offset += charCount * 2
		return string(utf16.Decode(units)), true
	}

	packetID, ok := readByte()
	if !ok || packetID != legacyCustomPayloadPacket {
		return false
	}
	channel, ok := readLegacyString()
	if !ok || channel != legacyPingHostChannel {
		return false
	}
	payloadSize, ok := readShort()
	if !ok || payloadSize != len(data)-offset {
		return false
	}
	protocol, ok := readByte()
	if !ok || protocol < legacyPingMinProtocol {
		return false
	}
	if _, ok := readLegacyString(); !ok {
		return false
	}
	port, ok := readInt()
	if !ok || port > 65535 {
		return false
	}
	return true
}

// writeLegacyKick writes the pre-1.7 kick packet: 0xFF, the UTF-16 code unit
// count as a big-endian short, then the reason in UTF-16BE.
func writeLegacyKick(w io.Writer, reason string) error {
	units := utf16.Encode([]rune(reason))
	buf := make([]byte, 3+2*len(units))
	buf[0] = 0xFF
	buf[1] = byte(len(units) >> 8)
	buf[2] = byte(len(units))
	for i, unit := range units {
		buf[3+2*i] = byte(unit >> 8)
		buf[4+2*i] = byte(unit)
	}
	_, err := w.Write(buf)
	return err
}

// login runs the login state once the protocol version is known.
func (c *serverConn) login() error {
	// login start

	pkt, err := c.readLoginPacket()
	if err != nil {
		return fmt.Errorf("read login start packet: %w", err)
	}

	if pkt.packetID != c.protocol.login.serverboundLoginStart {
		return fmt.Errorf("bad login start packet id")
	}

	var (
		username playerName
		uuid     UUID
	)

	err = pkt.readFields(&username, &uuid)
	if err != nil {
		// A name longer than sixteen characters fails vanilla's readUtf(16)
		// while the packet is decoded, so it never reaches the username check
		// and the client sees a decoder error. The text is fixed, so the mask
		// sends the same bytes; anything else is not a shape vanilla produces.
		if errors.Is(err, errPlayerNameTooLong) {
			return c.rejectLogin(genericReason(exceptionNameTooLong))
		}
		return fmt.Errorf("read login start packet: %w", err)
	}
	if !validPlayerName(string(username)) {
		return c.rejectLogin(genericReason(exceptionInvalidUsername))
	}
	profile, found := findProfile(c.profiles, string(username), uuid)

	// encrypt request

	var (
		serverId           String  = String("")
		publicKey          Bytes   = Bytes(c.rsaPublicKey)
		verifyToken        Bytes   = Bytes(make([]byte, 4))
		shouldAuthenticate Boolean = true
	)

	if _, err = rand.Read(verifyToken); err != nil {
		return fmt.Errorf("generate verify token: %w", err)
	}

	err = writePacket(c.writer, c.protocol.login.clientboundHello, &serverId, &publicKey, &verifyToken, &shouldAuthenticate)
	if err != nil {
		return fmt.Errorf("write encryption request: %w", err)
	}

	// encrypt response

	var (
		encryptedSharedSecret Bytes
		encryptedVerifyToken  Bytes

		sharedSecret         []byte
		decryptedVerifyToken []byte
	)

	pkt, err = c.readLoginPacket()
	if err != nil {
		return fmt.Errorf("read encrypt response: %w", err)
	}

	// A second Login Start is what vanilla's login listener answers with
	// java.lang.IllegalStateException: Unexpected hello packet: the state is no
	// longer HELLO, so Validate.validState fires before the packet is looked at.
	if pkt.packetID == c.protocol.login.serverboundLoginStart {
		return c.rejectLogin(genericReason(exceptionUnexpectedHello))
	}
	if pkt.packetID != c.protocol.login.serverboundKey {
		return fmt.Errorf("bad encrypt response packet id")
	}

	err = pkt.readFields(&encryptedSharedSecret, &encryptedVerifyToken)
	if err != nil {
		return fmt.Errorf("read encrypt response: %w", err)
	}

	// The order is vanilla's: handleKey runs ServerboundKeyPacket.isChallengeValid
	// and turns a bad challenge into java.lang.IllegalStateException: Protocol
	// error before it ever touches the secret key, so a bad challenge closes the
	// connection unencrypted and a good one fails inside the CFB8 stream. That
	// difference is drawn by vanilla too and the mask keeps it. The challenge is
	// the 4 random bytes this server sent moments ago, so an oracle on it
	// discloses nothing.
	//
	// The shared secret is the opposite case: it is the only secret on the wire,
	// so it is decrypted with the session-key countermeasure and never branched
	// on. See decryptSharedSecret.
	decryptedVerifyToken, verifyTokenOK := decryptVerifyToken(c.rsaPrivateKey, encryptedVerifyToken)
	if !verifyTokenOK || !challengesEqual(verifyToken, decryptedVerifyToken) {
		// Vanilla reports this through Connection.exceptionCaught, whose
		// message is fixed, so the mask sends the same bytes instead of
		// closing silently.
		return c.rejectLogin(genericReason(exceptionProtocolError))
	}

	sharedSecret, blockCipher, sharedSecretOK := c.decryptSharedSecret(encryptedSharedSecret)
	if !sharedSecretOK {
		return fmt.Errorf("decrypt shared secret")
	}

	c.reader = newCryptoReaderWithBlock(c.reader, blockCipher, sharedSecret)
	c.writer = newCryptoWriterWithBlock(c.writer, blockCipher, sharedSecret)

	// From here the connection is encrypted and every rejection is a Login
	// Disconnect inside it, exactly like the rejections vanilla sends after a
	// successful challenge. Nothing below branches on padding validity and the
	// password comparison is constant time. A peer that did not send a valid
	// secret cannot read this answer at all: it is encrypted under a random key
	// the peer never saw.
	var reason string
	if c.yggdrasil != nil {
		// Online-mode login: verify the player through the session server
		// instead of the pre-shared password and the static profile list.
		// Vanilla's client sends the bare challenge back, and this reports an
		// unknown player to the client rather than the API outage a second
		// session server round trip would guess at.
		if len(decryptedVerifyToken) != len(verifyToken) {
			return c.rejectLogin(genericReason(exceptionProtocolError))
		}

		serverID := minecraftServerID(string(serverId), sharedSecret, c.rsaPublicKey)
		profile, err = c.verifyYggdrasilLogin(string(username), uuid, serverID)
		if err != nil {
			reason = yggdrasilRejectReason(err)
		} else if !c.yggdrasilAllows(profile) {
			logYggdrasilNotAllowed(profile)
			reason = disconnectNotWhitelisted
		}
	} else {
		// The block carries the challenge followed by a fixed-size fingerprint
		// derived from the pre-shared password. The password itself never
		// travels on the wire.
		fingerprintOK, fingerprintErr := verifyPasswordFingerprint(c.password, verifyToken, decryptedVerifyToken[len(verifyToken):])
		if fingerprintErr != nil {
			return fmt.Errorf("verify password fingerprint: %w", fingerprintErr)
		}
		if !fingerprintOK {
			// Legacy mode has no vanilla equivalent, so the closest exit is
			// vanilla's "this server could not verify you"
			// (unverified_username). authservers_down would claim an outage that
			// does not exist. Only a peer that already sent the right password
			// can reach the profile check below, so the whitelist answer is
			// never visible to a guesser.
			reason = disconnectUnverifiedUsername
		} else if !found {
			// The password is shared, the profile list is not: only a holder of
			// the password can ever see this answer. Vanilla's whitelist
			// rejection is a translatable component like every other reason,
			// which is what this is now.
			reason = disconnectNotWhitelisted
		}
	}

	if reason != "" {
		if writeErr := writeDisconnectPacket(c.writer, c.protocol.login.clientboundLoginDisconnect, reason); writeErr != nil {
			return fmt.Errorf("write login disconnect: %w", writeErr)
		}
		return fmt.Errorf("authentication rejected")
	}

	// No Set Compression, which is the same wire as a vanilla server with
	// network-compression-threshold=-1: the startup padding preset reproduces a
	// login that ran without it, and the tunnel payloads are already compressed
	// or encrypted by whoever produced them. The client still negotiates the
	// compressed framing when the peer is a real server that enables it.
	if err = writeLoginFinished(c.writer, c.protocol, profile); err != nil {
		return fmt.Errorf("write login finished: %w", err)
	}

	var loginAcknowledgedLength int
	pkt, loginAcknowledgedLength, err = c.readLoginPacketWithLength()
	if err != nil {
		return fmt.Errorf("read login acknowledged: %w", err)
	}
	if pkt.packetID == c.protocol.login.serverboundLoginStart {
		return c.rejectLogin(genericReason(exceptionUnexpectedHello))
	}
	if pkt.packetID == c.protocol.login.serverboundKey {
		return c.rejectLogin(genericReason(exceptionUnexpectedKey))
	}
	if err = validateLoginAcknowledgedPacket(pkt, c.protocol.login.serverboundLoginAcknowledged); err != nil {
		return err
	}

	// Vanilla's 30 s applies to the login, not to the configuration that
	// follows, and the startup padding is validated against the longer budget,
	// so the window is restored before the padding starts.
	if err = c.deadlines.extendHandshake(handshakeTimeout); err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}

	return c.startProxy(loginAcknowledgedLength)
}

// readLoginPacket reads one login packet and answers the login window the way
// vanilla does. A read that runs out of the 30 s budget is not a silent close:
// vanilla's ServerLoginPacketListenerImpl sends multiplayer.disconnect.slow_login
// and then closes, so a probe that stops answering still sees a Login Disconnect.
func (c *serverConn) readLoginPacket() (*mcPacket, error) {
	pkt, err := readPacket(c.reader)
	c.noteLoginPacket(pkt, err)
	return pkt, err
}

func (c *serverConn) readLoginPacketWithLength() (*mcPacket, int, error) {
	pkt, length, err := readPacketWithLength(c.reader)
	c.noteLoginPacket(pkt, err)
	return pkt, length, err
}

func (c *serverConn) noteLoginPacket(pkt *mcPacket, err error) {
	if err == nil {
		c.loginHeard = true
		return
	}
	if !isTimeoutError(err) || !c.loginHeard {
		// Vanilla's login listener ticks from the intention and sends
		// slow_login at 600 ticks, but a connection that never sent Login
		// Start is closed by the 30 s read timeout instead, without a packet.
		// Observed: hello-then-silence gets slow_login, handshake-then-silence
		// does not.
		return
	}
	// The deadline that just fired is the login window itself, so the answer
	// gets a short window of its own; the connection is closed right after.
	_ = c.deadlines.beginClosingWriteWindow(loginTimeoutWriteWindow)
	_ = writeDisconnectPacket(c.writer, c.protocol.login.clientboundLoginDisconnect, disconnectSlowLogin)
}

// rejectLogin writes a Login Disconnect and returns the error that closes the
// connection. The reason goes through the current writer, so a fault before the
// cipher is installed is plaintext, exactly like vanilla's.
func (c *serverConn) rejectLogin(reason string) error {
	if err := writeDisconnectPacket(c.writer, c.protocol.login.clientboundLoginDisconnect, reason); err != nil {
		return fmt.Errorf("write login disconnect: %w", err)
	}
	return fmt.Errorf("login rejected: %s", reason)
}

func isTimeoutError(err error) bool {
	var netErr net.Error
	return err != nil && errors.As(err, &netErr) && netErr.Timeout()
}

// playerName is vanilla's Login Start name, read with readUtf(16). Utf8String
// fails the packet decode when the field is longer than sixteen characters (or
// more than forty-eight encoded bytes), before the username rule ever runs, and
// that failure reaches the client as a decoder error rather than an invalid
// username. The two are distinguished here so each gets the Login Disconnect
// reason vanilla sends for it.
type playerName string

var errPlayerNameTooLong = errors.New("player name longer than sixteen characters")

// maxPlayerNameEncodedLength is byteBufUtil.utf8MaxBytes(16): three bytes per
// character, the most a sixteen-character UTF-8 name can take.
const maxPlayerNameEncodedLength = 3 * maxPlayerNameLength

func (v *playerName) readFrom(r io.Reader) error {
	var length Varint
	if err := length.readFrom(r); err != nil {
		return fmt.Errorf("read player name: %w", err)
	}
	if length < 0 || length > maxPlayerNameEncodedLength {
		return errPlayerNameTooLong
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return fmt.Errorf("read player name: %w", err)
	}
	name := string(buf)
	// Utf8String counts Java chars (UTF-16 code units), so sixteen astral
	// characters are already longer than a name may be.
	if len(utf16.Encode([]rune(name))) > maxPlayerNameLength {
		return errPlayerNameTooLong
	}
	*v = playerName(name)
	return nil
}

// startProxy runs the startup padding and hands the connection to the tick
// stream. It is called once the login reached the configuration state.
func (c *serverConn) startProxy(loginAcknowledgedLength int) error {
	c.reader = newPaddingReader(c.reader, false, c.paddingChannel, c.protocol.configuration)
	if err := runPaddingSchedule(c.writer, false, loginAcknowledgedLength, c.paddingSchedule, c.paddingPause, c.paddingChannel, c.protocol.configuration); err != nil {
		_ = c.Close() // Unblock the startup reader if writing failed.
		return fmt.Errorf("run startup padding: %w", err)
	}

	packet := newTickStream(c.reader, c.writer, false, c.protocol.configuration, c.dataChannel, c.paddingChannel)
	c.lifecycleMu.Lock()
	if c.closed {
		c.lifecycleMu.Unlock()
		packet.Stop()
		return net.ErrClosed
	}
	c.packet = packet
	c.reader = packet
	c.writer = packet
	c.state = serverStateProxy
	c.lifecycleMu.Unlock()

	return nil
}

// validPlayerName mirrors vanilla's Login Start check in 26.x: at most sixteen
// bytes, all printable ASCII. The older "letters, digits and underscore"
// restriction was dropped, so filtering it here would reject players a vanilla
// server accepts.
func validPlayerName(name string) bool {
	if len(name) > maxPlayerNameLength {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] <= 32 || name[i] >= 127 {
			return false
		}
	}
	return true
}

// statusResponse is the status JSON a vanilla server of this version builds: a
// collapsed literal description, the player counts, and the version the server
// speaks. Vanilla writes "sample" only when the list is not empty, so a server
// with nobody online sends no sample key at all; the mask has no player list,
// and an empty array here would be a tell.
func statusResponse(version protocolVersion) string {
	return fmt.Sprintf(
		`{"description":"A Minecraft Server","players":{"max":20,"online":0},"version":{"name":%q,"protocol":%d},"enforcesSecureChat":true}`,
		version.name,
		version.number,
	)
}

func (c *serverConn) verifyYggdrasilLogin(username string, uuid UUID, serverID string) (loginProfile, error) {
	ctx, cancel := context.WithTimeout(c.ctx, yggdrasilVerifyTimeout)
	defer cancel()

	poll := yggdrasilVerifyFirstPoll
	for {
		account, err := c.yggdrasil.hasJoined(ctx, username, serverID)
		if err != nil {
			return loginProfile{}, err
		}
		if account != nil {
			profileUUID, err := normalizeMinecraftUUID(account.ID)
			if err != nil {
				return loginProfile{}, err
			}
			if profileUUID != uuid {
				return loginProfile{}, fmt.Errorf("%w: uuid", errYggdrasilProfileMismatch)
			}
			if account.Name != username {
				return loginProfile{}, fmt.Errorf("%w: name", errYggdrasilProfileMismatch)
			}
			return loginProfile{
				Username:   account.Name,
				UUID:       profileUUID,
				Properties: propertyListFromYggdrasil(account.Properties),
			}, nil
		}

		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return loginProfile{}, fmt.Errorf("%w: %q", errYggdrasilNotJoined, username)
		case <-timer.C:
		}
		if poll < yggdrasilVerifyMaxPoll {
			poll *= 2
			if poll > yggdrasilVerifyMaxPoll {
				poll = yggdrasilVerifyMaxPoll
			}
		}
	}
}

// yggdrasilRejectReason maps a verification failure to the reason vanilla sends.
// Vanilla answers a session the session server does not know with
// unverified_username and only a real outage with authservers_down; the mask
// keeps that split, and treats an API that answered with somebody other than
// the logging-in client as a verification failure rather than an outage the
// player can wait out.
func yggdrasilRejectReason(err error) string {
	if errors.Is(err, errYggdrasilNotJoined) || errors.Is(err, errYggdrasilProfileMismatch) {
		return disconnectUnverifiedUsername
	}
	return disconnectAuthServersDown
}

func validateLoginAcknowledgedPacket(pkt *mcPacket, packetID int) error {
	if pkt.packetID != packetID {
		return fmt.Errorf("bad login acknowledged packet id: %d", pkt.packetID)
	}
	if len(pkt.data) != 0 {
		return fmt.Errorf("bad login acknowledged packet data length: %d", len(pkt.data))
	}
	return nil
}

func (c *serverConn) Read(b []byte) (int, error) {
	err := c.handshake()
	if err != nil {
		return 0, fmt.Errorf("handshake: %w", err)
	}

	return c.reader.Read(b)
}

func (c *serverConn) Write(b []byte) (int, error) {
	err := c.handshake()
	if err != nil {
		return 0, fmt.Errorf("handshake: %w", err)
	}

	return c.writer.Write(b)
}

func (c *serverConn) Close() error {
	c.lifecycleMu.Lock()
	c.closed = true
	packet := c.packet
	c.lifecycleMu.Unlock()
	c.closeOnce.Do(func() {
		c.cancel()
		close(c.done)
	})
	if packet != nil {
		// Write returns once data is queued for the next tick, so a graceful
		// close has to flush the last tick instead of dropping it.
		_ = c.c.SetWriteDeadline(time.Now().Add(time.Second))
		_ = packet.Flush()
		packet.Stop()
	}
	return c.c.Close()
}

// paddingPause applies one padding pause, stopping early on Close.
func (c *serverConn) paddingPause(d time.Duration) error {
	return pausePadding(c.done, d)
}

func (c *serverConn) LocalAddr() net.Addr {
	return c.c.LocalAddr()
}

func (c *serverConn) RemoteAddr() net.Addr {
	return c.c.RemoteAddr()
}

func (c *serverConn) SetDeadline(t time.Time) error {
	return c.deadlines.setDeadline(t)
}

func (c *serverConn) SetReadDeadline(t time.Time) error {
	return c.deadlines.setReadDeadline(t)
}

func (c *serverConn) SetWriteDeadline(t time.Time) error {
	return c.deadlines.setWriteDeadline(t)
}

func wrapConnServer(ctx context.Context, c net.Conn, protocol protocolVersion, profiles []loginProfile, password string, rsaPrivateKeyDER []byte, rsaPublicKey []byte, paddingSchedule []paddingTurn, yggdrasil *yggdrasilVerifier, yggdrasilAllow map[UUID]string, dataChannel, paddingChannel string) (*serverConn, error) {
	if len(profiles) == 0 && yggdrasil == nil {
		return nil, fmt.Errorf("empty profiles")
	}
	if len(rsaPrivateKeyDER) == 0 {
		return nil, fmt.Errorf("empty rsa private key")
	}
	if len(rsaPublicKey) == 0 {
		return nil, fmt.Errorf("empty rsa public key")
	}
	rsaPrivateKey, err := x509.ParsePKCS1PrivateKey(rsaPrivateKeyDER)
	if err != nil {
		return nil, fmt.Errorf("parse rsa private key: %w", err)
	}

	connCtx, cancel := context.WithCancel(ctx)
	s := &serverConn{
		reader:          bufio.NewReader(c),
		writer:          c,
		c:               c,
		state:           serverStateHandshake,
		protocol:        protocol,
		profiles:        profiles,
		password:        password,
		rsaPrivateKey:   rsaPrivateKey,
		rsaPublicKey:    rsaPublicKey,
		dataChannel:     dataChannel,
		paddingChannel:  paddingChannel,
		yggdrasil:       yggdrasil,
		yggdrasilAllow:  yggdrasilAllow,
		paddingSchedule: paddingSchedule,
		deadlines:       newConnectionDeadlines(c),
		ctx:             connCtx,
		cancel:          cancel,
		done:            make(chan struct{}),
	}

	return s, nil
}
