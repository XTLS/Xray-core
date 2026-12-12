package xmc

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// The Encryption Response is the one place where a peer can get an answer out of
// the mask before it holds any secret, so every check on it has to be
// indistinguishable from every other. These tests drive the real serverConn.login
// over a scripted stream, so what the peer writes and what the server answers are
// both exact and no socket timing is involved.

// scriptedServer is one XMC server whose login a test drives packet by packet.
type scriptedServer struct {
	t *testing.T

	key    *rsa.PrivateKey
	conn   *serverConn
	reader *feedReader
	writer *syncWriter

	challenge []byte

	// requestLength is how many bytes the Encryption Request occupied, so the
	// answer (everything after it) can be decrypted on its own.
	requestLength int

	// respond feeds one Encryption Response and returns the server's answer.
	respond func(sharedSecret, verifyToken []byte) loginOutcome
}

// loginOutcome is what a peer observes after it wrote one Encryption Response:
// the bytes the server sent back and the error login() ended with.
type loginOutcome struct {
	answer []byte
	err    error
}

// newScriptedServer runs login() up to the Encryption Response. The peer sends
// the Login Start a client would and reads the Encryption Request back.
func newScriptedServer(t *testing.T, password string, profiles []loginProfile) *scriptedServer {
	t.Helper()
	return newScriptedServerAs(t, password, profiles, profiles[0].Username, profiles[0].UUID)
}

// newScriptedServerAs is newScriptedServer for a peer that logs in as a name the
// profile list does not contain, which is how the whitelist rejection is reached.
func newScriptedServerAs(t *testing.T, password string, profiles []loginProfile, loginName string, loginUUID UUID) *scriptedServer {
	t.Helper()

	key, err := DeriveRSAKey("oracle-test-password")
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	var inbound bytes.Buffer
	if err := writePacket(&inbound, latestProtocolVersion.login.serverboundLoginStart, new(String(loginName)), &loginUUID); err != nil {
		t.Fatal(err)
	}

	s := &scriptedServer{
		t:      t,
		key:    key,
		reader: newFeedReader(inbound.Bytes()),
		writer: &syncWriter{},
	}
	s.conn = &serverConn{
		reader:          s.reader,
		c:               &discardConn{},
		state:           serverStateHandshake,
		protocol:        latestProtocolVersion,
		profiles:        profiles,
		password:        password,
		rsaPrivateKey:   key,
		rsaPublicKey:    publicKey,
		dataChannel:     DefaultDataChannel,
		paddingChannel:  DefaultPaddingChannel,
		deadlines:       newConnectionDeadlines(&discardConn{}),
		done:            make(chan struct{}),
		yggdrasil:       nil,
		paddingSchedule: nil,
	}
	// The Encryption Request goes straight to the peer's socket, so it lands in
	// the same buffer the encrypted answer will.
	s.conn.writer = s.writer

	loginDone := make(chan error, 1)
	go func() { loginDone <- s.conn.login() }()

	// The Encryption Request is one packet and the server writes it as it goes;
	// wait until it is fully there instead of reading a writer that is still
	// being filled.
	deadline := time.Now().Add(10 * time.Second)
	for {
		// A frame that decoded fully is the only reliable signal that the
		// server has written all of it; counting frames would accept a
		// half-written one.
		if frames, ok := decodeAllPackets(s.writer.snapshot()); ok && frames == 1 {
			break
		}
		if time.Now().After(deadline) {
			select {
			case loginErr := <-loginDone:
				t.Fatalf("login returned before the encryption request: %v (wrote % x)", loginErr, s.writer.snapshot())
			default:
			}
			t.Fatalf("the server did not write the encryption request: % x", s.writer.snapshot())
		}
		time.Sleep(time.Millisecond)
	}

	// Parse the Encryption Request from a snapshot: the buffer keeps every byte
	// the server writes, later answers included.
	written := s.writer.snapshot()
	s.requestLength = countFrameBytes(written)
	request, err := readPacket(bytes.NewReader(written))
	if err != nil {
		t.Fatalf("read encryption request: %v", err)
	}
	if request.packetID != latestProtocolVersion.login.clientboundHello {
		t.Fatalf("login packet id = 0x%02x, want the encryption request", request.packetID)
	}
	var (
		serverID           String
		publicKeyField     Bytes
		verifyToken        Bytes
		shouldAuthenticate Boolean
	)
	if err := request.readFields(&serverID, &publicKeyField, &verifyToken, &shouldAuthenticate); err != nil {
		t.Fatalf("read encryption request fields: %v", err)
	}
	s.challenge = verifyToken

	// Feed the Encryption Response when the peer answers, and collect the
	// server's reply afterwards.
	s.respond = func(sharedSecret, verifyToken []byte) loginOutcome {
		sharedField := Bytes(append([]byte(nil), sharedSecret...))
		tokenField := Bytes(append([]byte(nil), verifyToken...))
		frame, err := encodePacket(latestProtocolVersion.login.serverboundKey, &sharedField, &tokenField)
		if err != nil {
			t.Fatalf("encode encryption response: %v", err)
		}
		s.reader.feed(frame)
		return s.await(loginDone)
	}

	return s
}

// await waits for login() to return and returns everything the server wrote.
func (s *scriptedServer) await(done <-chan error) loginOutcome {
	s.t.Helper()

	select {
	case err := <-done:
		return loginOutcome{answer: s.answer(), err: err}
	case <-time.After(20 * time.Second):
		s.t.Fatal("login did not return")
		return loginOutcome{}
	}
}

// validToken builds the second block a password-mode client sends: the challenge
// followed by the password, encrypted with the server's public key.
func (s *scriptedServer) validToken(password string) []byte {
	s.t.Helper()
	plaintext := append(append([]byte(nil), s.challenge...), []byte(password)...)
	return s.encrypt(plaintext)
}

// encrypt builds one PKCS#1 v1.5 block with the public key, exactly as a client
// does with Cipher.getInstance("RSA"). The ciphertext is emitted in its shortest
// form, so the tests also cover a peer whose implementation does not write the
// full modulus width.
func (s *scriptedServer) encrypt(plaintext []byte) []byte {
	s.t.Helper()

	k := s.key.Size()
	if len(plaintext) > k-11 {
		s.t.Fatalf("plaintext of %d bytes does not fit a %d-byte block", len(plaintext), k)
	}

	em := make([]byte, k)
	em[1] = 0x02
	padding := em[2 : k-1-len(plaintext)]
	if _, err := io.ReadFull(rand.Reader, padding); err != nil {
		s.t.Fatal(err)
	}
	for i := range padding {
		for padding[i] == 0 {
			if _, err := io.ReadFull(rand.Reader, padding[i:i+1]); err != nil {
				s.t.Fatal(err)
			}
		}
	}
	copy(em[k-len(plaintext):], plaintext)

	m := new(big.Int).SetBytes(em)
	c := new(big.Int).Exp(m, big.NewInt(int64(s.key.E)), s.key.N)
	return c.Bytes()
}

// answer returns everything the server wrote after the Encryption Request.
func (s *scriptedServer) answer() []byte {
	written := s.writer.snapshot()
	if s.requestLength > len(written) {
		return nil
	}
	return append([]byte(nil), written[s.requestLength:]...)
}

// decryptDisconnect decrypts the answer with the session key the test chose and
// returns the reason of the Login Disconnect inside it. Every server in these
// tests closes with that packet, so a peer that holds the key sees exactly this.
func (s *scriptedServer) decryptDisconnect(answer, sessionKey []byte) string {
	s.t.Helper()

	block, err := newAESCipher(sessionKey)
	if err != nil {
		s.t.Fatal(err)
	}
	plaintext := make([]byte, len(answer))
	newCFB8Decrypt(block, sessionKey).XORKeyStream(plaintext, answer)

	packet, err := readPacket(bytes.NewReader(plaintext))
	if err != nil {
		s.t.Fatalf("decrypt answer: %v (plaintext % x)", err, plaintext)
	}
	if packet.packetID != latestProtocolVersion.login.clientboundLoginDisconnect {
		s.t.Fatalf("packet id in the encrypted answer = 0x%02x, want a login disconnect", packet.packetID)
	}
	var reason String
	if err := packet.readFields(&reason); err != nil {
		s.t.Fatalf("read disconnect reason: %v", err)
	}
	return string(reason)
}

// plainDisconnectReason reads the reason of a Login Disconnect that was written
// before the cipher was installed, which is where vanilla answers a bad
// challenge.
func plainDisconnectReason(t *testing.T, answer []byte) string {
	t.Helper()

	packet, err := readPacket(bytes.NewReader(answer))
	if err != nil {
		t.Fatalf("read plaintext answer: %v (bytes % x)", err, answer)
	}
	if packet.packetID != latestProtocolVersion.login.clientboundLoginDisconnect {
		t.Fatalf("plaintext answer packet id = 0x%02x, want a login disconnect", packet.packetID)
	}
	var reason String
	if err := packet.readFields(&reason); err != nil {
		t.Fatalf("read plaintext disconnect reason: %v", err)
	}
	return string(reason)
}

// decodeAllPackets counts the packets a byte stream holds and reports whether
// the stream ended on a packet boundary and every packet decoded. A single
// frame that grows while it is being written therefore reports ok == false.
func decodeAllPackets(data []byte) (int, bool) {
	frames := 0
	rest := data
	for len(rest) > 0 {
		var length int
		size := 0
		for {
			if size >= len(rest) {
				return frames, false
			}
			b := rest[size]
			length |= int(b&0x7f) << (7 * size)
			size++
			if b&0x80 == 0 {
				break
			}
		}
		if size+length > len(rest) {
			return frames, false
		}
		if _, err := readPacket(bytes.NewReader(rest[:size+length])); err != nil {
			return frames, false
		}
		rest = rest[size+length:]
		frames++
	}
	return frames, true
}

// syncWriter is the peer's socket: login() writes to it from its own goroutine
// while the test reads, so every access is under one lock.
type syncWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncWriter) snapshot() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.buf.Bytes()...)
}

// feedReader hands a running login() the bytes the peer writes, one feed at a
// time, which a bytes.Reader cannot do once login() holds it.
type feedReader struct {
	mu      sync.Mutex
	cond    *sync.Cond
	pending []byte
	closed  bool
}

func newFeedReader(initial []byte) *feedReader {
	r := &feedReader{pending: append([]byte(nil), initial...)}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *feedReader) feed(data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending = append(r.pending, data...)
	r.cond.Broadcast()
}

func (r *feedReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.pending) == 0 && !r.closed {
		r.cond.Wait()
	}
	if len(r.pending) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

// discardConn satisfies net.Conn for a scripted server that never blocks.
type discardConn struct{}

func (discardConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (discardConn) Write(p []byte) (int, error)      { return len(p), nil }
func (discardConn) Close() error                     { return nil }
func (discardConn) LocalAddr() net.Addr              { return nil }
func (discardConn) RemoteAddr() net.Addr             { return nil }
func (discardConn) SetDeadline(time.Time) error      { return nil }
func (discardConn) SetReadDeadline(time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }

// TestEncryptionResponseBadSecretIsRandom checks the fallback itself: a block
// that does not unpad to exactly sixteen bytes must leave a random secret, not a
// truncated one and not the bytes the peer sent.
func TestEncryptionResponseBadSecretIsRandom(t *testing.T) {
	s := newScriptedServer(t, "right-password", []loginProfile{{Username: "TestUser"}})

	bad := s.encrypt(make([]byte, aesKeyLength))
	bad[0] ^= 0xff

	seen := make(map[string]bool)
	for range 8 {
		secret, block, ok := s.conn.decryptSharedSecret(bad)
		if !ok || block == nil {
			t.Fatal("a bad block must still yield a session key to carry on with")
		}
		seen[string(secret)] = true
	}
	if len(seen) < 2 {
		t.Fatal("every bad block produced the same session key; the fallback is not random")
	}

	// A block that unpads to the wrong length must take the same fallback. The
	// plaintext is not a session key, so it must not be used as one.
	for _, length := range []int{0, 1, 15, 17, 117} {
		short := s.encrypt(make([]byte, length))
		first, _, ok := s.conn.decryptSharedSecret(short)
		if !ok {
			t.Fatalf("%d-byte message: no session key", length)
		}
		second, _, ok := s.conn.decryptSharedSecret(short)
		if !ok {
			t.Fatalf("%d-byte message: no session key", length)
		}
		if bytes.Equal(first, second) {
			t.Fatalf("%d-byte message: the fallback secret repeats", length)
		}
		if len(first) != aesKeyLength {
			t.Fatalf("%d-byte message: secret is %d bytes", length, len(first))
		}
	}

	secret, _, ok := s.conn.decryptSharedSecret(s.encrypt(make([]byte, aesKeyLength)))
	if !ok || !bytes.Equal(secret, make([]byte, aesKeyLength)) {
		t.Fatalf("a valid block did not yield its plaintext: %x", secret)
	}
}

// TestEncryptionResponseDoesNotRevealPadding is the regression test for
// GHSA-ggm8-658p-x4mr. The pre-fix server called rsa.DecryptPKCS1v15 and
// returned before installing CFB8 when the padding or the plaintext length was
// wrong, so an invalid block closed the connection with no answer while a valid
// one got an encrypted Login Disconnect: one oracle bit per attempt against a
// static, public RSA key. The fixed server carries on with a random secret, so
// every one of these blocks must produce an answer of exactly the same length as
// the block a peer can verify, and none of them may be rejected before the
// cipher is installed.
func TestEncryptionResponseDoesNotRevealPadding(t *testing.T) {
	profiles := []loginProfile{{Username: "TestUser"}}
	password := "right-password"

	// Baseline: a well-formed block the peer chose the plaintext of, so it can
	// decrypt the answer. The password is wrong, which is what an oracle query
	// uses to make the server reach its single rejection.
	baselineServer := newScriptedServer(t, password, profiles)
	baseline := baselineServer.respond(baselineServer.encrypt(make([]byte, aesKeyLength)), baselineServer.validToken("wrong-password"))
	if baseline.err == nil {
		t.Fatal("the encryption response with a wrong password was accepted")
	}
	if len(baseline.answer) == 0 {
		t.Fatal("a valid block with a wrong password was not answered inside the encrypted stream")
	}
	if reason := baselineServer.decryptDisconnect(baseline.answer, make([]byte, aesKeyLength)); !strings.Contains(reason, "multiplayer.disconnect.unverified_username") {
		t.Fatalf("baseline disconnect reason = %s", reason)
	}
	want := len(baseline.answer)

	blocks := []struct {
		name string
		make func(*scriptedServer) []byte
	}{
		{"valid padding, empty message", func(s *scriptedServer) []byte { return s.encrypt(nil) }},
		{"valid padding, one-byte message", func(s *scriptedServer) []byte { return s.encrypt([]byte{1}) }},
		{"valid padding, fifteen-byte message", func(s *scriptedServer) []byte { return s.encrypt(make([]byte, 15)) }},
		{"valid padding, seventeen-byte message", func(s *scriptedServer) []byte { return s.encrypt(make([]byte, 17)) }},
		{"valid padding, longest message", func(s *scriptedServer) []byte { return s.encrypt(make([]byte, s.key.Size()-11)) }},
		{"ciphertext zero", func(s *scriptedServer) []byte { return make([]byte, s.key.Size()) }},
		{"ciphertext one", func(s *scriptedServer) []byte {
			block := make([]byte, s.key.Size())
			block[len(block)-1] = 1
			return block
		}},
		{"ciphertext equal to the modulus", func(s *scriptedServer) []byte {
			return s.key.N.FillBytes(make([]byte, s.key.Size()))
		}},
		{"empty field", func(*scriptedServer) []byte { return nil }},
		{"field longer than the modulus", func(*scriptedServer) []byte {
			block := make([]byte, 1023)
			if _, err := rand.Read(block); err != nil {
				t.Fatal(err)
			}
			return block
		}},
	}

	var fallbackCiphertexts [][]byte
	for _, tc := range blocks {
		t.Run(tc.name, func(t *testing.T) {
			s := newScriptedServer(t, password, profiles)
			out := s.respond(tc.make(s), s.validToken("wrong-password"))
			if out.err == nil {
				t.Fatal("the encryption response was accepted")
			}
			if strings.Contains(out.err.Error(), "verify token mismatch") {
				t.Fatalf("the block was rejected before the cipher was installed: %v", out.err)
			}
			if len(out.answer) != want {
				t.Fatalf("answer is %d bytes, want %d: the response depends on the shared-secret block", len(out.answer), want)
			}
			fallbackCiphertexts = append(fallbackCiphertexts, out.answer)
		})
	}

	// The fallback secret is random per connection, so two runs of the same
	// invalid block must not produce the same answer bytes.
	t.Run("fallback is fresh per connection", func(t *testing.T) {
		if len(fallbackCiphertexts) < 2 {
			t.Fatal("not enough answers collected")
		}
		if bytes.Equal(fallbackCiphertexts[0], fallbackCiphertexts[1]) {
			t.Fatal("the same ciphertext was sent for two random session keys")
		}
	})

	// The shape of an adaptive query: take a ciphertext that decrypts to a
	// session key and perturb it one bit at a time. Whatever padding each
	// perturbation happens to produce, the answer must keep the same length.
	t.Run("modified captured ciphertexts", func(t *testing.T) {
		s := newScriptedServer(t, password, profiles)
		captured := s.encrypt(make([]byte, aesKeyLength))
		for i := range 16 {
			modified := append([]byte(nil), captured...)
			modified[i%len(modified)] ^= 1 << (i % 8)

			query := newScriptedServer(t, password, profiles)
			out := query.respond(modified, query.validToken("wrong-password"))
			if out.err == nil {
				t.Fatal("the modified ciphertext was accepted")
			}
			if len(out.answer) != want {
				t.Fatalf("query %d answered %d bytes, want %d", i, len(out.answer), want)
			}
		}
	})
}

// TestEncryptionResponseChallengeIsPubliclyCheckable pins the one difference the
// server keeps on purpose: vanilla validates the challenge before it installs
// the cipher, so a wrong challenge is answered in plaintext with
// disconnect.genericReason, exactly as a vanilla server reports
// java.lang.IllegalStateException: Protocol error. The challenge is four random
// bytes the server sent a moment ago, so that shape discloses nothing.
func TestEncryptionResponseChallengeIsPubliclyCheckable(t *testing.T) {
	profiles := []loginProfile{{Username: "TestUser"}}

	s := newScriptedServer(t, "right-password", profiles)
	wrongChallenge := s.respond(s.encrypt(make([]byte, aesKeyLength)), s.encrypt([]byte{1, 2, 3, 4}))
	if wrongChallenge.err == nil || !strings.Contains(wrongChallenge.err.Error(), "login rejected") {
		t.Fatalf("a wrong challenge was not rejected: %v", wrongChallenge.err)
	}
	if reason := plainDisconnectReason(t, wrongChallenge.answer); !strings.Contains(reason, "Protocol error") {
		t.Fatalf("a bad challenge was not answered with the vanilla protocol error: %q", reason)
	}

	s = newScriptedServer(t, "right-password", profiles)
	goodChallenge := s.respond(s.encrypt(make([]byte, aesKeyLength)), s.validToken("wrong-password"))
	if goodChallenge.err == nil {
		t.Fatal("a wrong password was accepted")
	}
	if len(goodChallenge.answer) == 0 {
		t.Fatal("a good challenge with a wrong password was not answered inside the encrypted stream")
	}
}

// TestEncryptionResponseRejectionsAreInsideTheStream checks what a peer that
// holds the session key actually receives: a Login Disconnect, with the reason
// vanilla uses. The whitelist answer is only reachable after the password
// matched, so a guesser never sees it.
func TestEncryptionResponseRejectionsAreInsideTheStream(t *testing.T) {
	t.Run("wrong password", func(t *testing.T) {
		s := newScriptedServer(t, "right-password", []loginProfile{{Username: "TestUser"}})
		out := s.respond(s.encrypt(make([]byte, aesKeyLength)), s.validToken("wrong-password"))
		if out.err == nil {
			t.Fatal("a wrong password was accepted")
		}
		if reason := s.decryptDisconnect(out.answer, make([]byte, aesKeyLength)); !strings.Contains(reason, "multiplayer.disconnect.unverified_username") {
			t.Fatalf("disconnect reason = %s", reason)
		}
	})

	t.Run("unknown profile", func(t *testing.T) {
		profiles := []loginProfile{{Username: "Known", UUID: UUID{9, 9, 9}}}

		s := newScriptedServerAs(t, "right-password", profiles, "TestUser", UUID{1, 2, 3})
		out := s.respond(s.encrypt(make([]byte, aesKeyLength)), s.validToken("right-password"))
		if out.err == nil {
			t.Fatal("an unknown profile was accepted")
		}
		if reason := s.decryptDisconnect(out.answer, make([]byte, aesKeyLength)); !strings.Contains(reason, "multiplayer.disconnect.not_whitelisted") {
			t.Fatalf("disconnect reason = %s", reason)
		}

		// The same answer, from a peer that sent a block it cannot use, must be
		// the same length: the whitelist rejection cannot become an oracle for
		// the block either.
		bad := newScriptedServerAs(t, "right-password", profiles, "TestUser", UUID{1, 2, 3})
		badOut := bad.respond(make([]byte, bad.key.Size()), bad.validToken("right-password"))
		if badOut.err == nil {
			t.Fatal("an unknown profile with an invalid shared secret was accepted")
		}
		if len(badOut.answer) != len(out.answer) {
			t.Fatalf("invalid shared secret answered %d bytes, valid one %d", len(badOut.answer), len(out.answer))
		}
	})
}

// TestEncryptionResponseExtremeFields checks the shapes at the edges of the two
// fields: they must fail cleanly, without a panic and without a different shape
// than any other failure, and the field-length limit itself is the only place
// where the packet is refused before decryption - which is public framing the
// peer chose.
func TestEncryptionResponseExtremeFields(t *testing.T) {
	profiles := []loginProfile{{Username: "TestUser"}}

	baseline := func(t *testing.T, shared, token []byte) loginOutcome {
		t.Helper()
		s := newScriptedServer(t, "right-password", profiles)
		return s.respond(shared, token)
	}

	t.Run("empty token field", func(t *testing.T) {
		out := baseline(t, make([]byte, 128), nil)
		if out.err == nil || !strings.Contains(out.err.Error(), "login rejected") {
			t.Fatalf("empty token: %v", out.err)
		}
		if reason := plainDisconnectReason(t, out.answer); !strings.Contains(reason, "Protocol error") {
			t.Fatalf("empty token answer = %q", reason)
		}
	})

	t.Run("token field one byte under the packet field limit", func(t *testing.T) {
		out := baseline(t, make([]byte, 128), make([]byte, 1023))
		if out.err == nil || !strings.Contains(out.err.Error(), "login rejected") {
			t.Fatalf("oversized token: %v", out.err)
		}
		if reason := plainDisconnectReason(t, out.answer); !strings.Contains(reason, "Protocol error") {
			t.Fatalf("oversized token answer = %q", reason)
		}
	})

	t.Run("token field at the packet field limit", func(t *testing.T) {
		out := baseline(t, make([]byte, 128), make([]byte, 1024))
		if out.err == nil || !strings.Contains(out.err.Error(), "read encrypt response") {
			t.Fatalf("token field at the limit: %v", out.err)
		}
		if len(out.answer) != 0 {
			t.Fatalf("token field at the limit got %d bytes", len(out.answer))
		}
	})

	t.Run("shared secret field at the packet field limit", func(t *testing.T) {
		out := baseline(t, make([]byte, 1024), nil)
		if out.err == nil || !strings.Contains(out.err.Error(), "read encrypt response") {
			t.Fatalf("shared secret field at the limit: %v", out.err)
		}
		if len(out.answer) != 0 {
			t.Fatalf("shared secret field at the limit got %d bytes", len(out.answer))
		}
	})
}

// countFrameBytes returns the byte length of the first frame in data.
func countFrameBytes(data []byte) int {
	var length int
	size := 0
	for {
		if size >= len(data) {
			return len(data)
		}
		b := data[size]
		length |= int(b&0x7f) << (7 * size)
		size++
		if b&0x80 == 0 {
			break
		}
	}
	return size + length
}
