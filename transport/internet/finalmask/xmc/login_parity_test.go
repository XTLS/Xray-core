package xmc

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// These tests pin the login-phase behaviour a vanilla server exposes before a
// connection is authenticated: the version a server presents and rejects, the
// status and legacy-ping exchanges, and the Login Disconnect reasons a client
// gets for the protocol faults vanilla reports through
// Connection.exceptionCaught. Every one of them was measured against vanilla
// 26.3, and a silent close where vanilla answers (or the other way around) is a
// fingerprint.

// newParityServer builds a server that presents pinned and returns the client
// side of the pipe. The caller drives the handshake.
func newParityServer(t *testing.T, pinned protocolVersion) (*serverConn, net.Conn) {
	t.Helper()

	key, err := DeriveRSAKey("login-parity")
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	clientRaw, serverRaw := net.Pipe()
	t.Cleanup(func() {
		_ = clientRaw.Close()
		_ = serverRaw.Close()
	})

	server, err := wrapConnServer(serverRaw, pinned, []loginProfile{{Username: "TestUser"}}, "password", x509.MarshalPKCS1PrivateKey(key), publicKey, nil, nil, nil, DefaultDataChannel, DefaultPaddingChannel)
	if err != nil {
		t.Fatal(err)
	}

	if err := clientRaw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return server, clientRaw
}

func startHandshake(server *serverConn) <-chan error {
	done := make(chan error, 1)
	go func() { done <- server.handshake() }()
	return done
}

func waitHandshake(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("handshake did not return")
		return nil
	}
}

// writeIntention writes the handshake packet that opens every connection.
func writeIntention(t *testing.T, conn net.Conn, protocol Varint, nextState Varint) {
	t.Helper()
	var (
		address String        = "localhost"
		port    UnsignedShort = 25565
	)
	if err := writePacket(conn, handshakeServerboundIntention, &protocol, &address, &port, &nextState); err != nil {
		t.Fatal(err)
	}
}

// readLoginDisconnect reads one Login Disconnect from a plaintext stream.
func readLoginDisconnect(t *testing.T, conn net.Conn) string {
	t.Helper()
	packet, err := readPacket(conn)
	if err != nil {
		t.Fatalf("read login disconnect: %v", err)
	}
	if packet.packetID != latestProtocolVersion.login.clientboundLoginDisconnect {
		t.Fatalf("packet id = 0x%02x, want a login disconnect", packet.packetID)
	}
	var reason String
	if err := packet.readFields(&reason); err != nil {
		t.Fatal(err)
	}
	return string(reason)
}

// TestServerRejectsOtherProtocolVersions checks the mask presents one release
// and rejects every other protocol version exactly like the vanilla server of
// that release: outdated_client below 754, incompatible above, and the version
// argument is the presented release for every row.
func TestServerRejectsOtherProtocolVersions(t *testing.T) {
	for _, pinned := range protocolVersions {
		for _, client := range []Varint{900, 767, 777} {
			if client == pinned.number {
				continue
			}

			server, conn := newParityServer(t, pinned)
			done := startHandshake(server)
			writeIntention(t, conn, client, 2)

			reason := readLoginDisconnect(t, conn)
			key := "multiplayer.disconnect.incompatible"
			if client < 754 {
				key = "multiplayer.disconnect.outdated_client"
			}
			want := `{"translate":"` + key + `","with":["` + pinned.name + `"]}`
			if reason != want {
				t.Fatalf("server %s, client %d: reason = %s, want %s", pinned.name, client, reason, want)
			}

			err := waitHandshake(t, done)
			if err == nil || !strings.Contains(err.Error(), "unsupported protocol version") {
				t.Fatalf("server %s, client %d: handshake error = %v", pinned.name, client, err)
			}
		}
	}

	// A client that names the presented version is still accepted, so the table
	// did not turn the check into a blanket rejection.
	server, conn := newParityServer(t, protocolVersions[0])
	done := startHandshake(server)
	writeIntention(t, conn, protocolVersions[0].number, 2)
	var uuid UUID
	if err := writePacket(conn, protocolVersions[0].login.serverboundLoginStart, new(String("TestUser")), &uuid); err != nil {
		t.Fatal(err)
	}
	packet, err := readPacket(conn)
	if err != nil {
		t.Fatalf("matching version did not reach the encryption request: %v", err)
	}
	if packet.packetID != protocolVersions[0].login.clientboundHello {
		t.Fatalf("packet id = 0x%02x, want the encryption request", packet.packetID)
	}
	_ = conn.Close()
	_ = waitHandshake(t, done)
}

// TestServerPresentsConfiguredVersionInStatus checks the status response reports
// the row the server presents, for every row, and that no empty sample list is
// sent (vanilla omits the key when nobody is online).
func TestServerPresentsConfiguredVersionInStatus(t *testing.T) {
	for _, pinned := range protocolVersions {
		server, conn := newParityServer(t, pinned)
		done := startHandshake(server)
		writeIntention(t, conn, pinned.number, 1)
		if err := writePacket(conn, statusServerboundRequest); err != nil {
			t.Fatal(err)
		}

		packet, err := readPacket(conn)
		if err != nil {
			t.Fatalf("%s: read status response: %v", pinned.name, err)
		}
		if packet.packetID != statusClientboundResponse {
			t.Fatalf("%s: status packet id = 0x%02x", pinned.name, packet.packetID)
		}
		var payload String
		if err := packet.readFields(&payload); err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf(`"version":{"name":%q,"protocol":%d}`, pinned.name, pinned.number)
		if !strings.Contains(string(payload), want) {
			t.Fatalf("%s: status = %s", pinned.name, string(payload))
		}
		if strings.Contains(string(payload), `"sample"`) {
			t.Fatalf("%s: status carries an empty sample list: %s", pinned.name, string(payload))
		}

		_ = conn.Close()
		_ = waitHandshake(t, done)
	}
}

// TestStatusAnswersOneRequestAndClosesOnPing checks the status state the way
// vanilla's ServerStatusPacketListenerImpl runs it: a second Status Request is
// answered with a close instead of another status, and a Ping is answered and
// then closes.
func TestStatusAnswersOneRequestAndClosesOnPing(t *testing.T) {
	t.Run("duplicate status request", func(t *testing.T) {
		server, conn := newParityServer(t, latestProtocolVersion)
		done := startHandshake(server)
		writeIntention(t, conn, latestProtocolVersion.number, 1)
		if err := writePacket(conn, statusServerboundRequest); err != nil {
			t.Fatal(err)
		}
		if _, err := readPacket(conn); err != nil {
			t.Fatalf("read first status response: %v", err)
		}

		// The second request closes the connection: no second response, no
		// disconnect packet (the status state has none). The caller closes the
		// socket once handshake returns its error, which is what the test
		// checks here.
		if err := writePacket(conn, statusServerboundRequest); err != nil {
			t.Fatal(err)
		}
		if err := waitHandshake(t, done); err == nil || !strings.Contains(err.Error(), "duplicate status request") {
			t.Fatalf("handshake error = %v", err)
		}
	})

	t.Run("ping without status request", func(t *testing.T) {
		server, conn := newParityServer(t, latestProtocolVersion)
		done := startHandshake(server)
		writeIntention(t, conn, latestProtocolVersion.number, 1)

		payload := Long(0x1122334455667788)
		if err := writePacket(conn, statusServerboundPing, &payload); err != nil {
			t.Fatal(err)
		}

		packet, err := readPacket(conn)
		if err != nil {
			t.Fatalf("read pong: %v", err)
		}
		if packet.packetID != statusClientboundPong {
			t.Fatalf("pong packet id = 0x%02x", packet.packetID)
		}
		var echoed Long
		if err := packet.readFields(&echoed); err != nil {
			t.Fatal(err)
		}
		if echoed != payload {
			t.Fatalf("pong payload = %x, want %x", echoed, payload)
		}

		if err := waitHandshake(t, done); err == nil || !strings.Contains(err.Error(), "ping") {
			t.Fatalf("handshake error = %v", err)
		}
	})
}

// readLegacyKick reads the pre-1.7 kick packet back and returns its reason.
func readLegacyKick(t *testing.T, conn net.Conn) string {
	t.Helper()
	header := make([]byte, 3)
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatalf("read legacy kick header: %v", err)
	}
	if header[0] != 0xFF {
		t.Fatalf("legacy kick prefix = 0x%02x", header[0])
	}
	units := make([]uint16, binary.BigEndian.Uint16(header[1:]))
	payload := make([]byte, 2*len(units))
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatalf("read legacy kick body: %v", err)
	}
	for i := range units {
		units[i] = binary.BigEndian.Uint16(payload[2*i:])
	}
	return string(utf16.Decode(units))
}

func legacyPingPayload(t *testing.T) []byte {
	t.Helper()

	var payload bytes.Buffer
	writeString := func(value string) {
		units := utf16.Encode([]rune(value))
		var length [2]byte
		binary.BigEndian.PutUint16(length[:], uint16(len(units)))
		payload.Write(length[:])
		for _, unit := range units {
			var encoded [2]byte
			binary.BigEndian.PutUint16(encoded[:], unit)
			payload.Write(encoded[:])
		}
	}

	payload.WriteByte(legacyCustomPayloadPacket)
	writeString(legacyPingHostChannel)
	// The payload length covers everything after this short.
	var body bytes.Buffer
	body.WriteByte(legacyPingMinProtocol)
	hostLength := uint16(len(utf16.Encode([]rune("localhost"))))
	var encoded [2]byte
	binary.BigEndian.PutUint16(encoded[:], hostLength)
	body.Write(encoded[:])
	for _, unit := range utf16.Encode([]rune("localhost")) {
		binary.BigEndian.PutUint16(encoded[:], unit)
		body.Write(encoded[:])
	}
	var port [4]byte
	binary.BigEndian.PutUint32(port[:], 25565)
	body.Write(port[:])

	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(body.Len()))
	payload.Write(length[:])
	payload.Write(body.Bytes())
	return payload.Bytes()
}

// TestLegacyPingResponses pins both legacy server-list-ping answers vanilla's
// LegacyQueryHandler builds: the 1.3 form carries only motd and counts, the 1.4
// form the 1.6 form add the format marker, the constant 127 and the release.
func TestLegacyPingResponses(t *testing.T) {
	t.Run("1.3", func(t *testing.T) {
		server, conn := newParityServer(t, latestProtocolVersion)
		done := startHandshake(server)
		if _, err := conn.Write([]byte{legacyPingPrefix}); err != nil {
			t.Fatal(err)
		}
		if got, want := readLegacyKick(t, conn), "A Minecraft Server§0§20"; got != want {
			t.Fatalf("legacy ping = %q, want %q", got, want)
		}
		_ = conn.Close()
		_ = waitHandshake(t, done)
	})

	t.Run("1.4", func(t *testing.T) {
		server, conn := newParityServer(t, protocolVersions[0])
		done := startHandshake(server)
		if _, err := conn.Write([]byte{legacyPingPrefix, legacyPingVersionOne}); err != nil {
			t.Fatal(err)
		}
		want := "§1\x00127\x001.21.1\x00A Minecraft Server\x000\x0020"
		if got := readLegacyKick(t, conn); got != want {
			t.Fatalf("legacy ping = %q, want %q", got, want)
		}
		_ = conn.Close()
		_ = waitHandshake(t, done)
	})

	t.Run("1.6", func(t *testing.T) {
		server, conn := newParityServer(t, latestProtocolVersion)
		done := startHandshake(server)
		payload := append([]byte{legacyPingPrefix, legacyPingVersionOne}, legacyPingPayload(t)...)
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		want := "§1\x00127\x0026.3\x00A Minecraft Server\x000\x0020"
		if got := readLegacyKick(t, conn); got != want {
			t.Fatalf("legacy ping = %q, want %q", got, want)
		}
		_ = conn.Close()
		_ = waitHandshake(t, done)
	})

	t.Run("invalid 1.6 payload is not answered", func(t *testing.T) {
		server, conn := newParityServer(t, latestProtocolVersion)
		done := startHandshake(server)
		// Wrong plugin channel: vanilla resets the reader and lets the frame
		// decoder fail, so no legacy answer is written.
		payload := append([]byte{legacyPingPrefix, legacyPingVersionOne, legacyCustomPayloadPacket, 0x00, 0x00}, make([]byte, 8)...)
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}

		if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil {
			t.Fatalf("an invalid legacy payload was answered with % x", buf)
		}
		_ = conn.Close()
		_ = waitHandshake(t, done)
	})
}

// TestLoginTimeouts checks the two timeout shapes vanilla draws: a connection
// that never sent Login Start is closed silently, and one that did gets
// multiplayer.disconnect.slow_login at the login deadline.
func TestLoginTimeouts(t *testing.T) {
	t.Run("silent before login start", func(t *testing.T) {
		server, conn := newParityServer(t, latestProtocolVersion)
		server.handshakeWindow = 100 * time.Millisecond
		done := startHandshake(server)
		writeIntention(t, conn, latestProtocolVersion.number, 2)

		if err := waitHandshake(t, done); err == nil {
			t.Fatal("the handshake was accepted without logging in")
		}

		if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil {
			t.Fatalf("a silent login was answered with % x", buf)
		}
	})

	t.Run("slow login after login start", func(t *testing.T) {
		server, conn := newParityServer(t, latestProtocolVersion)
		server.handshakeWindow = 100 * time.Millisecond
		done := startHandshake(server)
		writeIntention(t, conn, latestProtocolVersion.number, 2)

		var uuid UUID
		if err := writePacket(conn, latestProtocolVersion.login.serverboundLoginStart, new(String("TestUser")), &uuid); err != nil {
			t.Fatal(err)
		}
		// Read the encryption request so the server is waiting for the answer.
		if _, err := readPacket(conn); err != nil {
			t.Fatal(err)
		}

		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if got := readLoginDisconnect(t, conn); got != disconnectSlowLogin {
			t.Fatalf("timeout reason = %s, want %s", got, disconnectSlowLogin)
		}
		if err := waitHandshake(t, done); err == nil {
			t.Fatal("a stalled login was accepted")
		}
	})
}

// TestLoginFaultReasons pins the Login Disconnect a client gets for each
// protocol fault vanilla reports through Connection.exceptionCaught.
func TestLoginFaultReasons(t *testing.T) {
	t.Run("invalid characters in username", func(t *testing.T) {
		server, conn := newParityServer(t, latestProtocolVersion)
		done := startHandshake(server)
		writeIntention(t, conn, latestProtocolVersion.number, 2)

		var uuid UUID
		if err := writePacket(conn, latestProtocolVersion.login.serverboundLoginStart, new(String("name with space")), &uuid); err != nil {
			t.Fatal(err)
		}
		if got, want := readLoginDisconnect(t, conn), genericReason(exceptionInvalidUsername); got != want {
			t.Fatalf("reason = %s, want %s", got, want)
		}
		_ = conn.Close()
		_ = waitHandshake(t, done)
	})

	t.Run("username over the readUtf limit", func(t *testing.T) {
		server, conn := newParityServer(t, latestProtocolVersion)
		done := startHandshake(server)
		writeIntention(t, conn, latestProtocolVersion.number, 2)

		var uuid UUID
		if err := writePacket(conn, latestProtocolVersion.login.serverboundLoginStart, new(String(strings.Repeat("a", 17))), &uuid); err != nil {
			t.Fatal(err)
		}
		if got, want := readLoginDisconnect(t, conn), genericReason(exceptionNameTooLong); got != want {
			t.Fatalf("reason = %s, want %s", got, want)
		}
		_ = conn.Close()
		_ = waitHandshake(t, done)
	})

	t.Run("second login start", func(t *testing.T) {
		server, conn := newParityServer(t, latestProtocolVersion)
		done := startHandshake(server)
		writeIntention(t, conn, latestProtocolVersion.number, 2)

		var uuid UUID
		if err := writePacket(conn, latestProtocolVersion.login.serverboundLoginStart, new(String("TestUser")), &uuid); err != nil {
			t.Fatal(err)
		}
		if _, err := readPacket(conn); err != nil {
			t.Fatalf("read encryption request: %v", err)
		}
		if err := writePacket(conn, latestProtocolVersion.login.serverboundLoginStart, new(String("TestUser")), &uuid); err != nil {
			t.Fatal(err)
		}
		if got, want := readLoginDisconnect(t, conn), genericReason(exceptionUnexpectedHello); got != want {
			t.Fatalf("reason = %s, want %s", got, want)
		}
		_ = conn.Close()
		_ = waitHandshake(t, done)
	})
}

// TestYggdrasilRejectReason pins the split vanilla draws between a session the
// API does not know and an API outage: only the outage is authservers_down.
func TestYggdrasilRejectReason(t *testing.T) {
	if got := yggdrasilRejectReason(errYggdrasilNotJoined); got != disconnectUnverifiedUsername {
		t.Fatalf("not-joined reason = %s", got)
	}
	if got := yggdrasilRejectReason(fmt.Errorf("%w: uuid", errYggdrasilProfileMismatch)); got != disconnectUnverifiedUsername {
		t.Fatalf("mismatch reason = %s", got)
	}
	if got := yggdrasilRejectReason(errors.New("yggdrasil hasJoined: 503")); got != disconnectAuthServersDown {
		t.Fatalf("outage reason = %s", got)
	}
}
