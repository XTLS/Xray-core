package tsudoku

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func testKeys() Keys {
	up := make([]byte, 32)
	down := make([]byte, 32)
	rand.Read(up)
	rand.Read(down)
	return Keys{Up: up, Down: down}
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func TestGridCount(t *testing.T) {
	if len(Grids) != 288 {
		t.Fatalf("expected 288 grids, got %d", len(Grids))
	}
}

func TestStreamDeterministic(t *testing.T) {
	a := NewStream([]byte("password"), "label")
	b := NewStream([]byte("password"), "label")
	for i := 0; i < 100; i++ {
		if x, y := a.Intn(1000), b.Intn(1000); x != y {
			t.Fatalf("stream mismatch at %d: %d != %d", i, x, y)
		}
	}
	c := NewStream([]byte("password"), "other")
	if a.Intn(1000) == 0 && c.Intn(1000) == 0 {
		// only a sanity check, not an assertion
		t.Log("both zero, unlikely but possible")
	}
}

func TestPackedRoundTrip(t *testing.T) {
	keys := testKeys()
	sizes := []int{0, 1, 2, 3, 4, 5, 7, 8, 63, 64, 255, 256, 1023, 4096, 65535}
	rates := []float64{0, 0.05, 0.25, 0.5, 1}
	for _, rate := range rates {
		for _, size := range sizes {
			data := randomBytes(size)
			enc := NewPackedEncoder(keys, Up, rate)
			dec := NewPackedDecoder(keys, Up)
			var wire []byte
			// feed the encoder in small chunks to mimic stream writes
			for i := 0; i < len(data); i += 333 {
				end := i + 333
				if end > len(data) {
					end = len(data)
				}
				wire = enc.Append(wire, data[i:end])
			}
			if len(wire)%5 != 0 {
				t.Fatalf("rate=%v size=%d: wire length %d is not a multiple of 5", rate, size, len(wire))
			}
			out := make([]byte, len(data)+len(wire))
			n := dec.Decode(out, wire)
			if n != len(data) {
				t.Fatalf("rate=%v size=%d: decoded %d bytes", rate, size, n)
			}
			if !bytes.Equal(out[:n], data) {
				t.Fatalf("rate=%v size=%d: payload mismatch", rate, size)
			}
		}
	}
}

func TestPackedEpochRotation(t *testing.T) {
	keys := testKeys()
	data := randomBytes(EpochSymbols*2/4*4/4*4 + 1024)
	enc := NewPackedEncoder(keys, Up, 0.1)
	dec := NewPackedDecoder(keys, Up)
	wire := enc.Append(nil, data)
	out := make([]byte, len(data)+len(wire))
	n := dec.Decode(out, wire)
	if n != len(data) || !bytes.Equal(out[:n], data) {
		t.Fatalf("epoch rotation round trip failed: got %d bytes", n)
	}
}

func TestDatagramRoundTrip(t *testing.T) {
	keys := testKeys()
	for _, rate := range []float64{0, 0.2, 1} {
		enc := NewDatagrams(keys, Up).NewEncoder(rate)
		dec := NewDatagrams(keys, Up)
		for _, size := range []int{1, 2, 7, 64, 1200} {
			payload := randomBytes(size)
			wire := enc.Append(nil, payload)
			if len(wire)%5 != 0 {
				t.Fatalf("rate=%v size=%d: datagram length %d", rate, size, len(wire))
			}
			out := make([]byte, len(payload)+len(wire))
			n, err := dec.Decode(out, wire)
			if err != nil {
				t.Fatalf("rate=%v size=%d: decode error %v", rate, size, err)
			}
			if !bytes.Equal(out[:n], payload) {
				t.Fatalf("rate=%v size=%d: datagram mismatch", rate, size)
			}
		}
	}
}

func TestDatagramRejectsGarbage(t *testing.T) {
	d := NewDatagrams(testKeys(), Up)
	if _, err := d.Decode(make([]byte, 64), []byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for non multiple of 5")
	}
	if _, err := d.Decode(make([]byte, 64), nil); err == nil {
		t.Fatal("expected error for empty datagram")
	}
}

func TestPadderRateBounds(t *testing.T) {
	if p := newPadder(0, 0); p.inv != 0 {
		t.Fatalf("rate 0 should not pad")
	}
	if p := newPadder(1, 0); p.rate != 65536 {
		t.Fatalf("rate 1 -> %d", p.rate)
	}
	if p := newPadder(-1, 0); p.rate != 0 {
		t.Fatalf("negative rate clamped -> %d", p.rate)
	}
	if p := newPadder(2, 0); p.rate != 65536 {
		t.Fatalf("rate > 1 clamped -> %d", p.rate)
	}
}

// pipePair returns two connected in-memory net.Conn.
func pipePair() (net.Conn, net.Conn) {
	client, server := net.Pipe()
	return client, server
}

func TestTCPConnEcho(t *testing.T) {
	cfg := &Config{Password: "hunter2", PaddingRate: 0.3}
	client, server := pipePair()
	cConn, err := newTCPConn(client, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	sConn, err := newTCPConn(server, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	payload := randomBytes(20000)

	go func() {
		_, _ = sConn.Write(payload)
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cConn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}

	go func() {
		_, _ = cConn.Write(payload[:5000])
	}()
	got2 := make([]byte, 5000)
	if _, err := io.ReadFull(sConn, got2); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !bytes.Equal(got2, payload[:5000]) {
		t.Fatal("reverse payload mismatch")
	}
}

func TestUDPConnEcho(t *testing.T) {
	cfg := &Config{Password: "hunter2", PaddingRate: 0.5}
	a, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()

	ca, err := newUDPConn(a, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := newUDPConn(b, cfg, false)
	if err != nil {
		t.Fatal(err)
	}

	// client -> server
	payload := randomBytes(1000)
	if _, err := ca.WriteTo(payload, b.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2000)
	_ = cb.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := cb.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("client->server mismatch: got %d bytes", n)
	}

	// server -> client
	if _, err := cb.WriteTo(payload, from); err != nil {
		t.Fatal(err)
	}
	buf2 := make([]byte, 2000)
	_ = ca.SetReadDeadline(time.Now().Add(2 * time.Second))
	n2, _, err := ca.ReadFrom(buf2)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !bytes.Equal(buf2[:n2], payload) {
		t.Fatalf("server->client mismatch: got %d bytes", n2)
	}
}

func TestConfigCheck(t *testing.T) {
	if err := (&Config{}).Check(); err == nil {
		t.Fatal("empty password accepted")
	}
	if err := (&Config{Password: "x"}).Check(); err != nil {
		t.Fatal(err)
	}
}
