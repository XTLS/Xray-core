package tlsspoof

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"syscall"
	"time"
)

type Method int

const (
	MethodWrongSequence Method = iota
	MethodWrongChecksum
	MethodWrongAcknowledgment
	MethodWrongMD5Sig
	MethodWrongTimestamp
)

const (
	MethodNameWrongSequence       = "wrong-sequence"
	MethodNameWrongChecksum       = "wrong-checksum"
	MethodNameWrongAcknowledgment = "wrong-ack"
	MethodNameWrongMD5Sig         = "wrong-md5"
	MethodNameWrongTimestamp      = "wrong-timestamp"
)

func ParseOptions(spoof, method string) (string, Method, error) {
	if spoof == "" {
		if method != "" {
			return "", 0, errors.New("spoof_method requires spoof")
		}
		return "", 0, nil
	}
	if net.ParseIP(spoof) != nil {
		return "", 0, errors.New("tls_spoof: IP-literal server names are not allowed")
	}
	if !PlatformSupported {
		return "", 0, errors.New("tls_spoof is not supported on this platform")
	}
	parsedMethod, err := ParseMethod(method)
	if err != nil {
		return "", 0, err
	}
	return spoof, parsedMethod, nil
}

func ParseMethod(s string) (Method, error) {
	switch s {
	case "", MethodNameWrongSequence:
		return MethodWrongSequence, nil
	case MethodNameWrongChecksum:
		return MethodWrongChecksum, nil
	case MethodNameWrongAcknowledgment:
		return MethodWrongAcknowledgment, nil
	case MethodNameWrongMD5Sig:
		return MethodWrongMD5Sig, nil
	case MethodNameWrongTimestamp:
		return MethodWrongTimestamp, nil
	default:
		return 0, fmt.Errorf("tls_spoof: unknown method: %s", s)
	}
}

func (m Method) String() string {
	switch m {
	case MethodWrongSequence:
		return MethodNameWrongSequence
	case MethodWrongChecksum:
		return MethodNameWrongChecksum
	case MethodWrongAcknowledgment:
		return MethodNameWrongAcknowledgment
	case MethodWrongMD5Sig:
		return MethodNameWrongMD5Sig
	case MethodWrongTimestamp:
		return MethodNameWrongTimestamp
	default:
		return "unknown"
	}
}

type rawSpoofer interface {
	Inject(payload []byte) error
	Close() error
}

// dropConfirmer is implemented by spoofers that can see inbound packets.
// Windows does the confirm inside run() so it doesn't need it.
type dropConfirmer interface {
	// supported=false: platform can't see inbound at all
	ConfirmDrop(timeout time.Duration) (confirmed, supported bool, err error)
}

// fallbackMode is used when no dup ack came in time
type fallbackMode int

const (
	// default, imo a lost ack should not kill the connection
	fallbackPassthrough fallbackMode = iota
	fallbackDelay
	fallbackClose
)

const (
	defaultConfirmTimeout = 2 * time.Second
	defaultConfirmDelay   = 50 * time.Millisecond
)

// TODO: expose in json config
type confirmConfig struct {
	// only for wrong-sequence, other methods have nothing to wait for
	enabled  bool
	timeout  time.Duration
	fallback fallbackMode
	delay    time.Duration
}

type Conn struct {
	net.Conn
	spoofer        rawSpoofer
	fakeHello      []byte
	injectionCount int
	maxInjections  int // how many times to inject; default 1
	confirm        confirmConfig
}

// NewConn wraps a connection with TLS spoofing. maxInjections controls how
// many Write() calls will trigger a fake ClientHello injection (0 or 1 = single-shot).
func NewConn(conn net.Conn, method Method, fakeSNI string, maxInjections int) (*Conn, error) {
	confirm := defaultConfirmConfig(method)
	spoofer, err := newRawSpoofer(conn, method, confirm)
	if err != nil {
		return nil, wrapPermissionError(err)
	}
	result, err := newConn(conn, spoofer, fakeSNI, maxInjections, confirm)
	if err != nil {
		spoofer.Close()
		return nil, err
	}
	return result, nil
}

func defaultConfirmConfig(method Method) confirmConfig {
	return confirmConfig{
		enabled:  method == MethodWrongSequence,
		timeout:  defaultConfirmTimeout,
		fallback: fallbackPassthrough,
		delay:    defaultConfirmDelay,
	}
}

func newConn(conn net.Conn, spoofer rawSpoofer, fakeSNI string, maxInjections int, confirm confirmConfig) (*Conn, error) {
	fakeHello, err := buildFakeClientHello(fakeSNI)
	if err != nil {
		return nil, func(err error, m string) error { return err }(err, "tls_spoof: build fake ClientHello")
	}
	if maxInjections <= 0 {
		maxInjections = 1
	}
	return &Conn{
		Conn:          conn,
		spoofer:       spoofer,
		fakeHello:     fakeHello,
		maxInjections: maxInjections,
		confirm:       confirm,
	}, nil
}

func (c *Conn) Write(b []byte) (n int, err error) {
	if c.injectionCount >= c.maxInjections {
		return c.Conn.Write(b)
	}
	err = c.spoofer.Inject(c.fakeHello)
	if err != nil {
		return 0, func(err error, m string) error { return err }(err, "tls_spoof: inject")
	}
	c.injectionCount++

	if err := c.confirmFakeDropped(); err != nil {
		c.spoofer.Close()
		return 0, err
	}

	n, err = c.Conn.Write(b)

	// must close after Write, on windows Close() waits for run() to catch the real
	// packet. Closing before it just timed out and the reorder never happened.
	if c.injectionCount >= c.maxInjections {
		closeErr := c.spoofer.Close()
		if closeErr != nil && err == nil {
			return n, func(err error, m string) error { return err }(closeErr, "tls_spoof: close spoofer")
		}
	}
	return n, err
}

func (c *Conn) confirmFakeDropped() error {
	if !c.confirm.enabled {
		return nil
	}
	confirmer, ok := c.spoofer.(dropConfirmer)
	if !ok {
		return nil
	}
	confirmed, supported, err := confirmer.ConfirmDrop(c.confirm.timeout)
	if err != nil {
		return func(err error, m string) error { return err }(err, "tls_spoof: confirm fake drop")
	}
	if confirmed {
		return nil
	}
	if !supported {
		// can't confirm here, small delay is better than abort imo
		time.Sleep(c.confirm.delay)
		return nil
	}
	switch c.confirm.fallback {
	case fallbackClose:
		return errors.New("tls_spoof: fake-drop confirmation timed out")
	case fallbackDelay:
		time.Sleep(c.confirm.delay)
		return nil
	default: // fallbackPassthrough
		return nil
	}
}

func (c *Conn) Close() error {
	return func(e1, e2 error) error {
		if e1 != nil {
			return e1
		}
		return e2
	}(c.Conn.Close(), c.spoofer.Close())
}

func (c *Conn) ReaderReplaceable() bool {
	return true
}

func (c *Conn) WriterReplaceable() bool {
	return c.injectionCount >= c.maxInjections
}

func (c *Conn) Upstream() any {
	return c.Conn
}

// wrapPermissionError adds platform-specific hints when the spoofer fails
// due to insufficient privileges.
func wrapPermissionError(err error) error {
	if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
		return err
	}
	switch runtime.GOOS {
	case "linux":
		return fmt.Errorf("%w\n  Hint: run as root, or grant capabilities:\n  sudo setcap cap_net_raw,cap_net_admin+ep /path/to/xray", err)
	case "darwin":
		return fmt.Errorf("%w\n  Hint: TLS spoofing requires root on macOS. Run with: sudo ./xray", err)
	case "freebsd":
		return fmt.Errorf("%w\n  Hint: TLS spoofing requires root on FreeBSD. Run with: sudo ./xray", err)
	default:
		return err
	}
}
