package tsudoku

import (
	"bytes"
	"context"
	"math/rand/v2"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func testKey(s string) []byte { return []byte(s) }

func randomPayload(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(rand.Uint32())
	}
	return p
}

var sizes = []int{0, 1, 2, 3, 4, 5, 7, 63, 64, 65, 255, 1023, 4096, 65535}

func TestPackedRoundTrip(t *testing.T) {
	for _, l := range []layout{dense, lowEntropy} {
		for _, rate := range []float64{0, 0.25, 1} {
			e := newPackedEncoder(testKey("packed"), l, rate)
			d := newPackedDecoder(testKey("packed"), l)
			for _, n := range sizes {
				p := randomPayload(n)
				wire := e.Append(nil, p)
				if len(wire)%5 != 0 {
					t.Fatalf("layout %d rate %g: wire length %d is not a multiple of 5", l, rate, len(wire))
				}
				out := make([]byte, len(p)+4)
				got, err := d.Decode(out, wire)
				if err != nil {
					t.Fatalf("layout %d rate %g size %d: %v", l, rate, n, err)
				}
				if !bytes.Equal(out[:got], p) {
					t.Fatalf("layout %d rate %g size %d: payload mismatch", l, rate, n)
				}
			}
		}
	}
}

// rawPair returns two ends of a loopback TCP connection, whose buffers let
// a writer finish after the reader has what it reads.
func rawPair(t *testing.T) (client, server gonet.Conn) {
	t.Helper()
	l, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan gonet.Conn, 1)
	go func() {
		s, err := l.Accept()
		if err != nil {
			t.Error(err)
		}
		accepted <- s
	}()
	client, err = gonet.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-accepted
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// pipePair returns the two mask connections of a pair.
func pipePair(t *testing.T, cfg *Config) (client, server gonet.Conn) {
	t.Helper()
	c, s := rawPair(t)
	return wrapPair(t, cfg, c, s)
}

func wrapPair(t *testing.T, cfg *Config, c, s gonet.Conn) (client, server gonet.Conn) {
	t.Helper()
	client, err := cfg.WrapConnClient(context.Background(), c, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err = cfg.WrapConnServer(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

func roundTrip(t *testing.T, from, to gonet.Conn, payload []byte) {
	t.Helper()
	werr := make(chan error, 1)
	go func() {
		_, err := from.Write(payload)
		werr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := readFull(to, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-werr; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
}

func readFull(c gonet.Conn, p []byte) (int, error) {
	n := 0
	for n < len(p) {
		m, err := c.Read(p[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func TestTCPConnRoundTrip(t *testing.T) {
	for _, low := range []bool{false, true} {
		for _, rate := range []float64{0, 0.25} {
			cfg := &Config{Key: testKey("conn"), LowEntropy: low, PaddingRate: rate}
			client, server := pipePair(t, cfg)
			up := randomPayload(5000)
			roundTrip(t, client, server, up)
			down := randomPayload(7001)
			roundTrip(t, server, client, down)
			// A second exchange reuses the packed phase.
			roundTrip(t, client, server, randomPayload(3))
			roundTrip(t, server, client, randomPayload(64<<10))
		}
	}
}

// TestTCPConnServerFirst covers a server that speaks before the client, as a
// proxy protocol's server may.
func TestTCPConnServerFirst(t *testing.T) {
	cfg := &Config{Key: testKey("server first"), LowEntropy: true}
	client, server := pipePair(t, cfg)
	roundTrip(t, server, client, randomPayload(300))
	roundTrip(t, client, server, randomPayload(300))
}

// TestTCPConnShortFirstWrites splits the handshake phase into writes of one
// byte, which must still decode.
func TestTCPConnShortFirstWrites(t *testing.T) {
	cfg := &Config{Key: testKey("short")}
	client, server := pipePair(t, cfg)
	payload := randomPayload(4 * handshakeBytes)
	got := make([]byte, len(payload))
	done := make(chan error, 1)
	go func() {
		for i := range payload {
			if _, err := client.Write(payload[i : i+1]); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	if _, err := readFull(server, got); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
}

// packetEnd is an end of an in-memory pair of packet connections.
type packetEnd struct {
	in, out chan []byte
}

func (e *packetEnd) ReadFrom(b []byte) (int, gonet.Addr, error) {
	d, ok := <-e.in
	if !ok {
		return 0, nil, gonet.ErrClosed
	}
	return copy(b, d), &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 1}, nil
}

func (e *packetEnd) WriteTo(b []byte, _ gonet.Addr) (int, error) {
	e.out <- append([]byte(nil), b...)
	return len(b), nil
}

func (e *packetEnd) Close() error                     { return nil }
func (e *packetEnd) LocalAddr() gonet.Addr            { return &gonet.UDPAddr{} }
func (e *packetEnd) SetDeadline(time.Time) error      { return nil }
func (e *packetEnd) SetReadDeadline(time.Time) error  { return nil }
func (e *packetEnd) SetWriteDeadline(time.Time) error { return nil }

func TestUDPConnRoundTrip(t *testing.T) {
	for _, low := range []bool{false, true} {
		for _, rate := range []float64{0, 0.5} {
			cfg := &Config{Key: testKey("udp"), LowEntropy: low, PaddingRate: rate}
			up, down := make(chan []byte, 1), make(chan []byte, 1)
			client, err := cfg.WrapPacketConnClient(context.Background(), &packetEnd{in: down, out: up}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			server, err := cfg.WrapPacketConnServer(context.Background(), &packetEnd{in: up, out: down})
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range []int{0, 1, 3, 200, 1400, 4000} { // 4000 at rate 0.5 fills most of a buf.Size read
				msg := randomPayload(n)
				if _, err := client.WriteTo(msg, nil); err != nil {
					t.Fatal(err)
				}
				out := make([]byte, buf.Size)
				got, _, err := server.ReadFrom(out)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(out[:got], msg) {
					t.Fatalf("low %v rate %g: %d-byte message came back as %d bytes", low, rate, n, got)
				}
				if _, err := server.WriteTo(msg, nil); err != nil {
					t.Fatal(err)
				}
				out = make([]byte, buf.Size)
				got, _, err = client.ReadFrom(out)
				if err != nil || !bytes.Equal(out[:got], msg) {
					t.Fatalf("low %v rate %g: downlink of %d bytes failed: %v", low, rate, n, err)
				}
			}
		}
	}
}

// TestWireShape checks what the peer sees: printable ASCII in the handshake
// phase of the dense layout, the alphabet of the low-entropy layout, and
// about 1.25 x (1 + paddingRate) bytes on the wire after it.
func TestWireShape(t *testing.T) {
	payload := randomPayload(64 << 10)

	wireOf := func(low bool, rate float64) []byte {
		cfg := &Config{Key: testKey("shape"), LowEntropy: low, PaddingRate: rate}
		c, s := rawPair(t)
		rec := &recorder{Conn: c}
		client, server := wrapPair(t, cfg, rec, s)
		roundTrip(t, client, server, payload)
		return rec.wire
	}

	dense := wireOf(false, 0)
	for _, b := range dense[:handshakeBytes*4] {
		if b != 0x0a && (b < 0x20 || b > 0x7e) {
			t.Fatalf("handshake byte %#x is not printable ASCII", b)
		}
	}
	packed := dense[handshakeBytes*4:]
	if ratio := float64(len(packed)) / float64(len(payload)-handshakeBytes); ratio > 1.30 {
		t.Fatalf("packed phase is %.3f x the payload", ratio)
	}
	low := wireOf(true, 0)
	for _, b := range low {
		if digit[b] == 0xFF {
			t.Fatalf("byte %#x is outside the low-entropy alphabet", b)
		}
	}
	padded := wireOf(true, 0.5)
	if ratio := float64(len(padded)) / float64(len(low)); ratio < 1.3 {
		t.Fatalf("padding at 0.5 made %d bytes of %d", len(padded), len(low))
	}
}

// recorder records what goes on the wire.
type recorder struct {
	gonet.Conn
	wire []byte
}

func (r *recorder) Write(p []byte) (int, error) {
	r.wire = append(r.wire, p...)
	return r.Conn.Write(p)
}
