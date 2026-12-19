package tlsspoof

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

type fakeSpoofer struct {
	injected int
	closed   bool
}

func (f *fakeSpoofer) Inject(payload []byte) error {
	f.injected++
	return nil
}

func (f *fakeSpoofer) Close() error {
	f.closed = true
	return nil
}

type confirmingFakeSpoofer struct {
	fakeSpoofer
	confirmed  bool
	supported  bool
	confirmErr error
	calls      int
}

func (f *confirmingFakeSpoofer) ConfirmDrop(timeout time.Duration) (bool, bool, error) {
	f.calls++
	return f.confirmed, f.supported, f.confirmErr
}

func newTestConn(t *testing.T, spoofer rawSpoofer, confirm confirmConfig) (*Conn, *bytes.Buffer) {
	t.Helper()
	buf := &bytes.Buffer{}
	var base net.Conn = &writeOnlyConn{w: buf}
	c, err := newConn(base, spoofer, "fake.example.com", 1, confirm)
	if err != nil {
		t.Fatal(err)
	}
	return c, buf
}

func TestWriteConfirmed(t *testing.T) {
	fs := &confirmingFakeSpoofer{confirmed: true, supported: true}
	c, buf := newTestConn(t, fs, confirmConfig{enabled: true, timeout: time.Second, fallback: fallbackClose, delay: time.Second})
	n, err := c.Write([]byte("real-clienthello"))
	if err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if n != len("real-clienthello") || buf.String() != "real-clienthello" {
		t.Fatalf("real data not written: n=%d buf=%q", n, buf.String())
	}
	if fs.injected != 1 || fs.calls != 1 || !fs.closed {
		t.Fatalf("unexpected spoofer state: %+v", fs)
	}
}

func TestWriteFallbackClose(t *testing.T) {
	fs := &confirmingFakeSpoofer{confirmed: false, supported: true}
	c, buf := newTestConn(t, fs, confirmConfig{enabled: true, timeout: time.Millisecond, fallback: fallbackClose, delay: time.Millisecond})
	_, err := c.Write([]byte("real"))
	if err == nil {
		t.Fatal("expected error from fallbackClose")
	}
	if buf.Len() != 0 {
		t.Fatalf("real data should not be sent on close fallback, got %q", buf.String())
	}
	if !fs.closed {
		t.Fatal("spoofer should be closed after a failed confirmation")
	}
}

func TestWriteFallbackDelay(t *testing.T) {
	fs := &confirmingFakeSpoofer{confirmed: false, supported: true}
	delay := 30 * time.Millisecond
	c, buf := newTestConn(t, fs, confirmConfig{enabled: true, timeout: time.Millisecond, fallback: fallbackDelay, delay: delay})
	start := time.Now()
	_, err := c.Write([]byte("real"))
	if err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if elapsed := time.Since(start); elapsed < delay {
		t.Fatalf("expected at least %v delay, got %v", delay, elapsed)
	}
	if buf.String() != "real" {
		t.Fatalf("real data not written: %q", buf.String())
	}
}

func TestWriteFallbackPassthrough(t *testing.T) {
	fs := &confirmingFakeSpoofer{confirmed: false, supported: true}
	delay := 50 * time.Millisecond
	c, buf := newTestConn(t, fs, confirmConfig{enabled: true, timeout: time.Millisecond, fallback: fallbackPassthrough, delay: delay})
	start := time.Now()
	if _, err := c.Write([]byte("real")); err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= delay {
		t.Fatalf("passthrough should not sleep, elapsed %v", elapsed)
	}
	if buf.String() != "real" {
		t.Fatalf("real data not written: %q", buf.String())
	}
}

func TestWriteUnsupportedConfirmerDelays(t *testing.T) {
	fs := &confirmingFakeSpoofer{confirmed: false, supported: false}
	delay := 30 * time.Millisecond
	// unsupported must not abort even with close fallback
	c, buf := newTestConn(t, fs, confirmConfig{enabled: true, timeout: time.Millisecond, fallback: fallbackClose, delay: delay})
	start := time.Now()
	if _, err := c.Write([]byte("real")); err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if elapsed := time.Since(start); elapsed < delay {
		t.Fatalf("expected blind delay of at least %v, got %v", delay, elapsed)
	}
	if buf.String() != "real" {
		t.Fatalf("real data not written: %q", buf.String())
	}
}

func TestWriteNonConfirmingSpoofer(t *testing.T) {
	fs := &fakeSpoofer{}
	c, buf := newTestConn(t, fs, confirmConfig{enabled: true, timeout: time.Second, fallback: fallbackClose, delay: time.Second})
	if _, err := c.Write([]byte("real")); err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if buf.String() != "real" {
		t.Fatalf("real data not written: %q", buf.String())
	}
}

func TestWriteConfirmationDisabled(t *testing.T) {
	fs := &confirmingFakeSpoofer{confirmed: false, supported: true}
	c, _ := newTestConn(t, fs, confirmConfig{enabled: false, timeout: time.Second, fallback: fallbackClose, delay: time.Second})
	if _, err := c.Write([]byte("real")); err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if fs.calls != 0 {
		t.Fatalf("ConfirmDrop should not be called when disabled, calls=%d", fs.calls)
	}
}

func TestWriteConfirmError(t *testing.T) {
	fs := &confirmingFakeSpoofer{confirmErr: errors.New("boom"), supported: true}
	c, _ := newTestConn(t, fs, confirmConfig{enabled: true, timeout: time.Second, fallback: fallbackPassthrough, delay: time.Millisecond})
	if _, err := c.Write([]byte("real")); err == nil {
		t.Fatal("expected the confirmation error to propagate")
	}
}

func TestBuildFakeClientHello(t *testing.T) {
	hello, err := buildFakeClientHello("www.example.com")
	if err != nil {
		t.Fatal("buildFakeClientHello returned error:", err)
	}
	if len(hello) == 0 {
		t.Fatal("buildFakeClientHello returned empty payload")
	}
	// TLS record header: content type 0x16 (handshake)
	if hello[0] != 0x16 {
		t.Fatalf("expected TLS handshake record type 0x16, got 0x%02x", hello[0])
	}
	// TLS version: 0x0301 (TLS 1.0 record layer)
	if hello[1] != 0x03 || hello[2] != 0x01 {
		t.Fatalf("unexpected TLS record version: 0x%02x%02x", hello[1], hello[2])
	}
	t.Logf("ClientHello payload length: %d bytes", len(hello))
}

func TestBuildFakeClientHelloEmptySNI(t *testing.T) {
	_, err := buildFakeClientHello("")
	if err == nil {
		t.Fatal("expected error for empty SNI")
	}
}

func TestParseMethod(t *testing.T) {
	tests := []struct {
		input    string
		expected Method
		hasErr   bool
	}{
		{"", MethodWrongSequence, false},
		{"wrong-sequence", MethodWrongSequence, false},
		{"wrong-checksum", MethodWrongChecksum, false},
		{"wrong-ack", MethodWrongAcknowledgment, false},
		{"wrong-md5", MethodWrongMD5Sig, false},
		{"wrong-timestamp", MethodWrongTimestamp, false},
		{"invalid", 0, true},
	}
	for _, tt := range tests {
		m, err := ParseMethod(tt.input)
		if tt.hasErr {
			if err == nil {
				t.Errorf("ParseMethod(%q): expected error, got nil", tt.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseMethod(%q): unexpected error: %v", tt.input, err)
			continue
		}
		if m != tt.expected {
			t.Errorf("ParseMethod(%q) = %v, want %v", tt.input, m, tt.expected)
		}
	}
}

func TestParseOptions(t *testing.T) {
	// Empty spoof should be a no-op
	sni, _, err := ParseOptions("", "")
	if err != nil {
		t.Fatal("ParseOptions(\"\", \"\"): unexpected error:", err)
	}
	if sni != "" {
		t.Fatalf("expected empty SNI, got %q", sni)
	}

	// spoof_method without spoof should error
	_, _, err = ParseOptions("", "wrong-checksum")
	if err == nil {
		t.Fatal("expected error when spoof_method set without spoof")
	}

	// Valid combo
	sni, method, err := ParseOptions("fake.example.com", "wrong-checksum")
	if err != nil {
		t.Fatal("ParseOptions: unexpected error:", err)
	}
	if sni != "fake.example.com" {
		t.Fatalf("expected SNI 'fake.example.com', got %q", sni)
	}
	if method != MethodWrongChecksum {
		t.Fatalf("expected MethodWrongChecksum, got %v", method)
	}

	// IP-literal should be rejected
	_, _, err = ParseOptions("1.2.3.4", "wrong-checksum")
	if err == nil {
		t.Fatal("expected error for IP-literal spoof")
	}
	_, _, err = ParseOptions("::1", "wrong-checksum")
	if err == nil {
		t.Fatal("expected error for IP-literal spoof")
	}
}

func TestMethodString(t *testing.T) {
	if MethodWrongSequence.String() != "wrong-sequence" {
		t.Fatalf("unexpected method string: %s", MethodWrongSequence.String())
	}
	if MethodWrongChecksum.String() != "wrong-checksum" {
		t.Fatalf("unexpected method string: %s", MethodWrongChecksum.String())
	}
}
