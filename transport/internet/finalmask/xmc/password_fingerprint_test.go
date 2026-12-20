package xmc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPasswordFingerprint(t *testing.T) {
	const password = "correct-horse-battery-staple"
	challenge := []byte{0x11, 0x22, 0x33, 0x44}
	otherChallenge := []byte{0x11, 0x22, 0x33, 0x45}

	proof, err := passwordFingerprint(password, challenge)
	if err != nil {
		t.Fatalf("derive password fingerprint: %v", err)
	}
	if len(proof) != passwordFingerprintSize {
		t.Fatalf("fingerprint length = %d, want %d", len(proof), passwordFingerprintSize)
	}
	if bytes.Contains(proof, []byte(password)) {
		t.Fatal("fingerprint contains the password")
	}

	again, err := passwordFingerprint(password, challenge)
	if err != nil {
		t.Fatalf("derive password fingerprint again: %v", err)
	}
	if !bytes.Equal(proof, again) {
		t.Fatal("fingerprint is not deterministic")
	}

	other, err := passwordFingerprint(password, otherChallenge)
	if err != nil {
		t.Fatalf("derive fingerprint for other challenge: %v", err)
	}
	if bytes.Equal(proof, other) {
		t.Fatal("fingerprint does not depend on the challenge")
	}

	wrongPasswordProof, err := passwordFingerprint("wrong-password", challenge)
	if err != nil {
		t.Fatalf("derive wrong-password fingerprint: %v", err)
	}
	if bytes.Equal(proof, wrongPasswordProof) {
		t.Fatal("fingerprint does not depend on the password")
	}

	for name, tc := range map[string]struct {
		password string
		proof    []byte
		want     bool
	}{
		"valid":             {password, proof, true},
		"wrong_password":    {password, wrongPasswordProof, false},
		"wrong_challenge":   {password, other, false},
		"raw_password":      {password, []byte(password), false},
		"old_challenge_raw": {password, challenge, false},
		"empty":             {password, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := verifyPasswordFingerprint(tc.password, challenge, tc.proof)
			if err != nil {
				t.Fatalf("verify password fingerprint: %v", err)
			}
			if got != tc.want {
				t.Fatalf("verifyPasswordFingerprint() = %v, want %v", got, tc.want)
			}
		})
	}
}

type recordingConn struct {
	net.Conn

	mu      sync.Mutex
	written []byte
}

func (c *recordingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.written = append(c.written, p[:n]...)
	c.mu.Unlock()
	return n, err
}

func (c *recordingConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.written)
}

func testLoginProfile() loginProfile {
	var id UUID
	for i := range id {
		id[i] = byte(i + 1)
	}
	return loginProfile{
		Username: "TestUser",
		UUID:     id,
		Properties: loginProperties{{
			Name:      "textures",
			Value:     "textures-value",
			Signature: "textures-signature",
			Signed:    true,
		}},
	}
}

func testRSAKey(t *testing.T, password string) (*rsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := DeriveRSAKey(password)
	if err != nil {
		t.Fatalf("derive RSA key: %v", err)
	}
	privateDER := x509.MarshalPKCS1PrivateKey(key)
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal RSA public key: %v", err)
	}
	return key, privateDER, publicDER
}

func runTestLogin(t *testing.T, protocol protocolVersion, serverPassword, clientPassword string) (clientErr, serverErr error, recorded []byte, rsaKey *rsa.PrivateKey) {
	t.Helper()
	rsaKey, privateDER, publicDER := testRSAKey(t, serverPassword)
	profile := testLoginProfile()
	clientSide, serverSide := net.Pipe()
	recorder := &recordingConn{Conn: clientSide}

	server, err := wrapConnServer(
		context.Background(),
		serverSide,
		protocol,
		[]loginProfile{profile},
		serverPassword,
		privateDER,
		publicDER,
		nil,
		nil,
		nil,
		DefaultDataChannel,
		DefaultPaddingChannel,
	)
	if err != nil {
		t.Fatalf("wrap server conn: %v", err)
	}
	server.handshakeWindow = 5 * time.Second
	client, err := newClientConn(
		context.Background(),
		context.Background(),
		recorder,
		protocol,
		[]loginProfile{profile},
		clientPassword,
		publicDER,
		"mc.example",
		nil,
		nil,
		DefaultDataChannel,
		DefaultPaddingChannel,
	)
	if err != nil {
		t.Fatalf("new client conn: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		serverErr = server.handshake()
	}()
	go func() {
		defer wg.Done()
		clientErr = client.handshake()
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("login handshake timed out")
	}

	recorded = recorder.bytes()
	_ = clientSide.Close()
	_ = serverSide.Close()
	_ = client.Close()
	_ = server.Close()
	return clientErr, serverErr, recorded, rsaKey
}

func TestPasswordFingerprintLogin(t *testing.T) {
	const password = "correct-horse-battery-staple"
	for _, protocol := range protocolVersions {
		t.Run(protocol.name, func(t *testing.T) {
			clientErr, serverErr, recorded, rsaKey := runTestLogin(t, protocol, password, password)
			if clientErr != nil {
				t.Fatalf("client login failed: %v", clientErr)
			}
			if serverErr != nil {
				t.Fatalf("server login failed: %v", serverErr)
			}
			if bytes.Contains(recorded, []byte(password)) {
				t.Fatal("password appears in bytes sent by the client")
			}

			reader := bytes.NewReader(recorded)
			if pkt, err := readPacket(reader); err != nil || pkt.packetID != handshakeServerboundIntention {
				t.Fatalf("first client packet = %+v, err = %v", pkt, err)
			}
			if pkt, err := readPacket(reader); err != nil || pkt.packetID != protocol.login.serverboundLoginStart {
				t.Fatalf("second client packet = %+v, err = %v", pkt, err)
			}
			keyPacket, err := readPacket(reader)
			if err != nil {
				t.Fatalf("read encryption response: %v", err)
			}
			if keyPacket.packetID != protocol.login.serverboundKey {
				t.Fatalf("encryption response packet id = 0x%02x, want 0x%02x", keyPacket.packetID, protocol.login.serverboundKey)
			}

			var encryptedSharedSecret, encryptedVerifyToken Bytes
			if err := keyPacket.readFields(&encryptedSharedSecret, &encryptedVerifyToken); err != nil {
				t.Fatalf("read encryption response fields: %v", err)
			}
			plaintext, err := rsa.DecryptPKCS1v15(nil, rsaKey, encryptedVerifyToken)
			if err != nil {
				t.Fatalf("decrypt verify token: %v", err)
			}
			if bytes.Contains(plaintext, []byte(password)) {
				t.Fatal("password appears in the verify token plaintext")
			}
			if len(plaintext) != 4+passwordFingerprintSize {
				t.Fatalf("verify token plaintext length = %d, want %d", len(plaintext), 4+passwordFingerprintSize)
			}
			challenge := plaintext[:4]
			expected, err := passwordFingerprint(password, challenge)
			if err != nil {
				t.Fatalf("derive expected fingerprint: %v", err)
			}
			if !bytes.Equal(plaintext[4:], expected) {
				t.Fatal("verify token does not carry the expected password fingerprint")
			}
		})
	}

	t.Run("long-password", func(t *testing.T) {
		longPassword := strings.Repeat("long-password-", 32)
		clientErr, serverErr, recorded, _ := runTestLogin(t, latestProtocolVersion, longPassword, longPassword)
		if clientErr != nil {
			t.Fatalf("client login failed: %v", clientErr)
		}
		if serverErr != nil {
			t.Fatalf("server login failed: %v", serverErr)
		}
		if bytes.Contains(recorded, []byte(longPassword)) {
			t.Fatal("password appears in bytes sent by the client")
		}
	})
}

func TestPasswordFingerprintWrongPassword(t *testing.T) {
	clientErr, serverErr, recorded, _ := runTestLogin(t, latestProtocolVersion, "server-password", "client-password")
	if serverErr == nil || !strings.Contains(serverErr.Error(), "authentication rejected") {
		t.Fatalf("server error = %v, want authentication rejected", serverErr)
	}
	if clientErr == nil || !strings.Contains(clientErr.Error(), "authentication rejected") {
		t.Fatalf("client error = %v, want authentication rejected", clientErr)
	}
	if bytes.Contains(recorded, []byte("server-password")) || bytes.Contains(recorded, []byte("client-password")) {
		t.Fatal("a password appears in bytes sent by the client")
	}
}

func TestServerRejectsPasswordInVerifyToken(t *testing.T) {
	const password = "legacy-password-in-packet"
	_, privateDER, publicDER := testRSAKey(t, password)
	profile := testLoginProfile()
	clientSide, serverSide := net.Pipe()
	server, err := wrapConnServer(
		context.Background(),
		serverSide,
		latestProtocolVersion,
		[]loginProfile{profile},
		password,
		privateDER,
		publicDER,
		nil,
		nil,
		nil,
		DefaultDataChannel,
		DefaultPaddingChannel,
	)
	if err != nil {
		t.Fatalf("wrap server conn: %v", err)
	}
	server.handshakeWindow = 5 * time.Second

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.handshake()
	}()
	defer func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
		_ = server.Close()
	}()

	protocolNumber := latestProtocolVersion.number
	serverAddress := String("mc.example")
	serverPort := UnsignedShort(25565)
	nextState := Varint(2)
	if err := writePacket(clientSide, handshakeServerboundIntention, &protocolNumber, &serverAddress, &serverPort, &nextState); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	username := String(profile.Username)
	if err := writePacket(clientSide, latestProtocolVersion.login.serverboundLoginStart, &username, &profile.UUID); err != nil {
		t.Fatalf("write login start: %v", err)
	}

	pkt, err := readPacket(clientSide)
	if err != nil {
		t.Fatalf("read encryption request: %v", err)
	}
	if pkt.packetID != latestProtocolVersion.login.clientboundHello {
		t.Fatalf("encryption request packet id = 0x%02x", pkt.packetID)
	}
	var (
		serverID           String
		publicKey          Bytes
		verifyToken        Bytes
		shouldAuthenticate Boolean
	)
	if err := pkt.readFields(&serverID, &publicKey, &verifyToken, &shouldAuthenticate); err != nil {
		t.Fatalf("read encryption request fields: %v", err)
	}
	key, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("parse server public key: %v", err)
	}
	rsaPublicKey, ok := key.(*rsa.PublicKey)
	if !ok {
		t.Fatal("server key is not RSA")
	}

	sharedSecret := make([]byte, aesKeyLength)
	if _, err := rand.Read(sharedSecret); err != nil {
		t.Fatalf("generate shared secret: %v", err)
	}
	encryptedSharedSecret, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPublicKey, sharedSecret)
	if err != nil {
		t.Fatalf("encrypt shared secret: %v", err)
	}
	// The old password mode returned the challenge with the raw password
	// appended. It must no longer be accepted.
	legacyPlaintext := append(append([]byte(nil), verifyToken...), []byte(password)...)
	encryptedVerifyToken, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPublicKey, legacyPlaintext)
	if err != nil {
		t.Fatalf("encrypt verify token: %v", err)
	}
	if err := writePacket(
		clientSide,
		latestProtocolVersion.login.serverboundKey,
		(*Bytes)(&encryptedSharedSecret),
		(*Bytes)(&encryptedVerifyToken),
	); err != nil {
		t.Fatalf("write encryption response: %v", err)
	}

	// The server writes an encrypted Login Disconnect after installing the
	// cipher; drain it so the write cannot block on the pipe.
	go func() {
		_, _ = io.Copy(io.Discard, clientSide)
	}()

	select {
	case err := <-serverErr:
		if err == nil || !strings.Contains(err.Error(), "authentication rejected") {
			t.Fatalf("server error = %v, want authentication rejected", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not reject the legacy password-bearing verify token")
	}
}
