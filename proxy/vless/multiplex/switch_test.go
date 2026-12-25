package multiplex

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
)

const testUserID = "27848739-7e62-4138-9fd3-098a63964b6b"

func testServerContext(t *testing.T, id string) context.Context {
	t.Helper()
	parsed, err := uuid.ParseString(id)
	if err != nil {
		t.Fatal(err)
	}
	user := &protocol.MemoryUser{Account: &vless.MemoryAccount{ID: protocol.NewID(parsed)}}
	return session.ContextWithInbound(context.Background(), &session.Inbound{User: user})
}

func testClientTCPContext(target net.Destination) context.Context {
	return session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
}

func testClientUDPContext(target net.Destination) context.Context {
	return session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
}

type testCloseWriter struct {
	*pipe.Writer
}

func (w testCloseWriter) Interrupt() {
	_ = w.Close()
}

func (w testCloseWriter) CloseWrite() error {
	return w.Close()
}

func testLinkPair() (*buf.Link, *buf.Link) {
	aR, aW := pipe.New(pipe.WithSizeLimit(4 << 20))
	bR, bW := pipe.New(pipe.WithSizeLimit(4 << 20))
	server := &buf.Link{Reader: aR, Writer: bW}
	client := &buf.Link{Reader: bR, Writer: testCloseWriter{aW}}
	return server, client
}

func testEchoDispatch(ctx context.Context, dest net.Destination, link *buf.Link) error {
	if err := buf.Copy(link.Reader, link.Writer); err != nil {
		return err
	}
	if closer, ok := link.Writer.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}

func testUDPEchoDispatch(ctx context.Context, dest net.Destination, link *buf.Link) error {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if !mb.IsEmpty() {
			if werr := link.Writer.WriteMultiBuffer(mb); werr != nil {
				return werr
			}
		} else {
			buf.ReleaseMulti(mb)
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

type testApp struct {
	link    *buf.Link
	inW     *pipe.Writer
	outR    *pipe.Reader
	chunks  chan string
	pending string
	stop    chan struct{}
}

func newTestApp() *testApp {
	inR, inW := pipe.New(pipe.WithSizeLimit(4 << 20))
	outR, outW := pipe.New(pipe.WithSizeLimit(4 << 20))
	a := &testApp{
		link:   &buf.Link{Reader: inR, Writer: outW},
		inW:    inW,
		outR:   outR,
		chunks: make(chan string, 256),
		stop:   make(chan struct{}),
	}
	go func() {
		for {
			mb, err := outR.ReadMultiBuffer()
			if len(mb) != 0 {
				var sb strings.Builder
				for _, b := range mb {
					sb.Write(b.Bytes())
				}
				buf.ReleaseMulti(mb)
				a.chunks <- sb.String()
			}
			if err != nil {
				return
			}
		}
	}()
	return a
}

func (a *testApp) write(s string) error {
	for len(s) != 0 {
		n := len(s)
		if n > 4096 {
			n = 4096
		}
		b := buf.New()
		if _, err := b.WriteString(s[:n]); err != nil {
			b.Release()
			return err
		}
		if err := a.inW.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			return err
		}
		s = s[n:]
	}
	return nil
}

func (a *testApp) closeInput() error {
	return a.inW.Close()
}

func (a *testApp) waitData(t *testing.T, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		if strings.HasPrefix(a.pending, want) {
			a.pending = a.pending[len(want):]
			return
		}
		if len(a.pending) >= len(want) {
			t.Fatalf("unexpected response %q, want prefix %q", a.pending, want)
		}
		select {
		case chunk := <-a.chunks:
			a.pending += chunk
		case <-deadline:
			t.Fatalf("timeout waiting for %q; got %q", want, a.pending)
		}
	}
}

func (a *testApp) expectNoData(t *testing.T, wait time.Duration) {
	t.Helper()
	if a.pending != "" {
		t.Fatalf("unexpected pending data %q", a.pending)
	}
	select {
	case chunk := <-a.chunks:
		t.Fatalf("unexpected data %q", chunk)
	case <-time.After(wait):
	}
}

func (a *testApp) cleanup() {
	_ = a.inW.Close()
	a.outR.Interrupt()
}

func switchConfig(afterBytes, afterDelayMs uint32, fallback bool) *vless.Multiplex {
	cfg := &vless.Multiplex{
		MaxInnerConns: 8,
		MaxReuseTimes: 1024,
	}
	if switchEnabled := true; switchEnabled {
		cfg.Switch = &vless.Switch{
			Enabled:         &switchEnabled,
			AfterBytes:      &afterBytes,
			AfterDelayMs:    &afterDelayMs,
			TimeoutMs:       1500,
			MaxPendingBytes: 4096,
			Fallback:        fallback,
		}
	}
	return cfg
}

func TestSwitchTCPMigrationOrderedStream(t *testing.T) {
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 80)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := switchConfig(4096, 0, false).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var switchOpened atomic.Int32
	var acceptErrs = make(chan error, 8)
	app := newTestApp()
	defer app.cleanup()

	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewSwitchServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		switchOpened.Add(1)
		if len(token) != 8 || dest != target {
			return nil, nil, fmt.Errorf("bad switch args token=%x dest=%v", token, dest)
		}
		srv, cli := testLinkPair()
		go func() {
			acceptErrs <- AcceptSwitch(serverCtx, testEchoDispatch, srv, &encoding.Addons{Flow: vless.XTS, Seed: token})
		}()
		return ctx, cli, nil
	})

	dispatchDone := make(chan error, 1)
	go func() { _, err := client.Dispatch(ctx, app.link); dispatchDone <- err }()

	var want strings.Builder
	for i := 0; i < 32; i++ {
		chunk := fmt.Sprintf("%04d-%s|", i, strings.Repeat("x", 987))
		want.WriteString(chunk)
		if err := app.write(chunk); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	app.waitData(t, want.String(), 10*time.Second)
	if got := switchOpened.Load(); got != 1 {
		t.Fatalf("switch opened %d times, want 1", got)
	}
	if err := app.write("after-switch"); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, "after-switch", 5*time.Second)

	_ = app.closeInput()
	select {
	case err := <-dispatchDone:
		if err != nil {
			t.Fatalf("Dispatch returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not finish after input EOF")
	}
	select {
	case err := <-acceptErrs:
		if err != nil {
			t.Fatalf("AcceptSwitch returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AcceptSwitch did not finish")
	}
}

func TestSwitchByteTriggerRequiresAnnouncedSession(t *testing.T) {
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 443)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := switchConfig(1024, 0, false).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var switchOpened atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewSwitchServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		switchOpened.Add(1)
		srv, cli := testLinkPair()
		go func() {
			_ = AcceptSwitch(serverCtx, testEchoDispatch, srv, &encoding.Addons{Flow: vless.XTS, Seed: token})
		}()
		return ctx, cli, nil
	})
	done := make(chan error, 1)
	go func() { _, err := client.Dispatch(ctx, app.link); done <- err }()

	payload := strings.Repeat("first-large-payload-", 150)
	if err := app.write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	app.waitData(t, payload, 10*time.Second)
	if got := switchOpened.Load(); got != 1 {
		t.Fatalf("switch opened %d times, want 1", got)
	}
	_ = app.closeInput()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not finish")
	}
}

func TestSwitchTimerTriggerAndAfterBytesZero(t *testing.T) {
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 80)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := switchConfig(0, 250, false).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var switchOpened atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewSwitchServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		switchOpened.Add(1)
		srv, cli := testLinkPair()
		go func() {
			_ = AcceptSwitch(serverCtx, testEchoDispatch, srv, &encoding.Addons{Flow: vless.XTS, Seed: token})
		}()
		return ctx, cli, nil
	})
	done := make(chan error, 1)
	go func() { _, err := client.Dispatch(ctx, app.link); done <- err }()

	deadline := time.Now().Add(5 * time.Second)
	for switchOpened.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := switchOpened.Load(); got != 1 {
		t.Fatalf("timer switch opened %d times, want 1", got)
	}
	if err := app.write("delayed"); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, "delayed", 5*time.Second)
	_ = app.closeInput()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not finish")
	}
}

func TestSwitchZeroTriggersStayOnMux(t *testing.T) {
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 80)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := switchConfig(0, 0, false).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var switchOpened atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewSwitchServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		switchOpened.Add(1)
		return nil, nil, fmt.Errorf("unexpected switch")
	})
	done := make(chan error, 1)
	go func() { _, err := client.Dispatch(ctx, app.link); done <- err }()
	if err := app.write("stay-mux"); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, "stay-mux", 5*time.Second)
	time.Sleep(300 * time.Millisecond)
	if got := switchOpened.Load(); got != 0 {
		t.Fatalf("switch opened %d times, want 0", got)
	}
	if err := app.write("still-mux"); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, "still-mux", 5*time.Second)
	_ = app.closeInput()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not finish")
	}
}

func TestSwitchFallbackKeepsMuxAlive(t *testing.T) {
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 80)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := switchConfig(1, 0, true).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var switchOpened atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		switchOpened.Add(1)
		return nil, nil, fmt.Errorf("unexpected open")
	})
	done := make(chan error, 1)
	go func() { _, err := client.Dispatch(ctx, app.link); done <- err }()
	if err := app.write("fallback-data"); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, "fallback-data", 5*time.Second)
	if got := switchOpened.Load(); got != 0 {
		t.Fatalf("switch opened %d times, want 0", got)
	}
	if err := app.write("fallback-again"); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, "fallback-again", 5*time.Second)
	_ = app.closeInput()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not finish")
	}
}

func TestSwitchDisabledByConfig(t *testing.T) {
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 80)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := switchConfig(1, 0, false).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	disabled := false
	cfg.Switch.Enabled = &disabled
	var switchOpened atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewSwitchServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		switchOpened.Add(1)
		return nil, nil, fmt.Errorf("unexpected switch")
	})
	done := make(chan error, 1)
	go func() { _, err := client.Dispatch(ctx, app.link); done <- err }()
	if err := app.write("disabled"); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, "disabled", 5*time.Second)
	if got := switchOpened.Load(); got != 0 {
		t.Fatalf("switch opened %d times, want 0", got)
	}
	_ = app.closeInput()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not finish")
	}
}

func TestSwitchPendingRegistry(t *testing.T) {
	userA := [16]byte{1}
	userB := [16]byte{2}
	s1 := &Session{ID: 11}
	s2 := &Session{ID: 12}
	token1 := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	token2 := [8]byte{0x21, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	token3 := [8]byte{0x31, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	p1 := &switchPending{user: userA, session: s1, expires: time.Now().Add(time.Minute)}
	p2 := &switchPending{user: userB, session: s2, expires: time.Now().Add(time.Minute)}
	p3 := &switchPending{user: userA, session: s1, expires: time.Now().Add(-time.Second)}
	t.Cleanup(func() {
		removeSwitchPending(token1, p1)
		removeSwitchPending(token2, p2)
		removeSwitchPending(token3, p3)
	})

	if ok, full := registerSwitchPending(token1, p1); !ok || full {
		t.Fatalf("register token1: ok=%v full=%v", ok, full)
	}
	if ok, full := registerSwitchPending(token1, p2); ok || full {
		t.Fatalf("duplicate token accepted: ok=%v full=%v", ok, full)
	}
	if popSwitchPending(token1[:7], userA) != nil {
		t.Fatal("short token accepted")
	}
	if popSwitchPending(token1[:], userB) != nil {
		t.Fatal("token used by another user")
	}
	if got := popSwitchPending(token1[:], userA); got != p1 {
		t.Fatalf("pop token1 = %v, want p1", got)
	}
	if popSwitchPending(token1[:], userA) != nil {
		t.Fatal("token reusable")
	}

	if ok, _ := registerSwitchPending(token2, p1); !ok {
		t.Fatal("register token2 failed")
	}
	if ok, _ := registerSwitchPending(token3, p3); !ok {
		t.Fatal("register token3 failed")
	}
	if popSwitchPending(token2[:], userA) != nil {
		t.Fatal("old session token was not replaced")
	}
	if popSwitchPending(token3[:], userA) != nil {
		t.Fatal("expired pending token was accepted")
	}
}

func TestClientSwitchPendingLimit(t *testing.T) {
	sw := &clientSwitch{cfg: &vless.Switch{MaxPendingBytes: 1234}}
	if got := sw.pendingLimit(); got != 1234 {
		t.Fatalf("pendingLimit = %d, want 1234", got)
	}
	sw.cfg.MaxPendingBytes = 0
	if got := sw.pendingLimit(); got != vless.DefaultSwitchMaxPending {
		t.Fatalf("zero pendingLimit = %d", got)
	}
	sw.cfg.MaxPendingBytes = vless.MaxSwitchPendingBytes + 1
	if got := sw.pendingLimit(); got != vless.MaxSwitchPendingBytes {
		t.Fatalf("oversized pendingLimit = %d", got)
	}
}

func TestSwitchTimeoutFailsClosed(t *testing.T) {
	target := net.TCPDestination(net.DomainAddress("example.com"), 80)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg := switchConfig(1, 0, false)
	cfg.Switch.TimeoutMs = 150
	cfg, err := cfg.NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var switchOpened atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		go func() {
			for {
				mb, err := srv.Reader.ReadMultiBuffer()
				buf.ReleaseMulti(mb)
				if err != nil {
					return
				}
			}
		}()
		return ctx, cli, nil
	}, func(ctx context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		switchOpened.Add(1)
		return nil, nil, fmt.Errorf("unexpected switch open")
	})
	done := make(chan error, 1)
	go func() { _, err := client.Dispatch(ctx, app.link); done <- err }()

	if err := app.write("timeout"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("switch timeout did not fail the stream")
	}
	elapsed := time.Since(start)
	if elapsed < 100*time.Millisecond {
		t.Fatalf("switch failed before timeout elapsed: %v", elapsed)
	}
	if got := switchOpened.Load(); got != 0 {
		t.Fatalf("switch opened %d times, want 0", got)
	}
	app.expectNoData(t, 50*time.Millisecond)
}

func TestSwitchFallbackDisabledFailsClosed(t *testing.T) {
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 80)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := switchConfig(1, 0, false).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var switchOpened atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		switchOpened.Add(1)
		return nil, nil, fmt.Errorf("unexpected switch open")
	})
	done := make(chan error, 1)
	go func() { _, err := client.Dispatch(ctx, app.link); done <- err }()
	if err := app.write("fail-closed"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("switch cancellation did not fail the stream")
	}
	app.expectNoData(t, 50*time.Millisecond)
	if got := switchOpened.Load(); got != 0 {
		t.Fatalf("switch opened %d times, want 0", got)
	}
}

func TestSwitchQueuedDataReachesServerAtEOF(t *testing.T) {
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 80)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := switchConfig(1024, 0, false).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var got atomic.Int64
	readAll := func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		defer common.Close(link.Writer)
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			got.Add(int64(mb.Len()))
			buf.ReleaseMulti(mb)
			if err != nil {
				if err == io.EOF {
					return nil
				}
				return err
			}
		}
	}
	app := newTestApp()
	defer app.cleanup()
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewSwitchServerWorker(serverCtx, readAll, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		go func() {
			_ = AcceptSwitch(serverCtx, readAll, srv, &encoding.Addons{Flow: vless.XTS, Seed: token})
		}()
		return ctx, cli, nil
	})
	done := make(chan error, 1)
	go func() { _, err := client.Dispatch(ctx, app.link); done <- err }()

	payload := strings.Repeat("queued-at-eof-", 4096)
	if err := app.write(payload); err != nil {
		t.Fatal(err)
	}
	_ = app.closeInput()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Dispatch returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Dispatch did not finish")
	}
	deadline := time.Now().Add(5 * time.Second)
	for got.Load() < int64(len(payload)) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got.Load() != int64(len(payload)) {
		t.Fatalf("server got %d bytes, want %d", got.Load(), len(payload))
	}
}

func TestSwitchPendingPerUserCap(t *testing.T) {
	user := [16]byte{0xFE, 0xED}
	var tokens [][8]byte
	var pendings []*switchPending
	for i := 0; i < maxSwitchPendingUser; i++ {
		var token [8]byte
		token[0] = byte(i)
		token[1] = byte(i >> 8)
		token[7] = 0xA5
		p := &switchPending{session: &Session{}, user: user}
		ok, full := registerSwitchPending(token, p)
		if !ok || full {
			t.Fatalf("register %d: ok=%v full=%v", i, ok, full)
		}
		tokens = append(tokens, token)
		pendings = append(pendings, p)
	}
	var token [8]byte
	token[0] = 0xFF
	token[1] = 0xFF
	token[7] = 0xA5
	p := &switchPending{session: &Session{}, user: user}
	if ok, full := registerSwitchPending(token, p); ok || !full {
		t.Fatalf("over cap: ok=%v full=%v", ok, full)
	}
	for i, token := range tokens {
		removeSwitchPending(token, pendings[i])
	}
	removeSwitchPending(token, p)
}

func TestSwitchOpenKeepsLinkContext(c *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, cli := testLinkPair()
	defer common.Interrupt(srv.Reader)
	defer common.Interrupt(srv.Writer)
	var got context.Context
	client := &Client{openSwitch: func(c context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		got = c
		return c, cli, nil
	}}
	sw := &clientSwitch{c: client, s: &Session{}, ctx: ctx, cfg: &vless.Switch{TimeoutMs: 1000}}
	link, err := sw.open(make([]byte, 8))
	if err != nil {
		c.Fatal(err)
	}
	if got == nil || got.Err() != nil {
		c.Fatalf("dedicated link context was already canceled: %v", got)
	}
	if link != cli {
		c.Fatal("unexpected link")
	}
	time.Sleep(50 * time.Millisecond)
	if err := got.Err(); err != nil {
		c.Fatalf("dedicated link context canceled after open: %v", err)
	}
	cancel()
	select {
	case <-got.Done():
	case <-time.After(time.Second):
		c.Fatal("dedicated link context did not follow the switch context")
	}
}

func TestSwitchOpenTimeoutCancelsDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gotCh := make(chan context.Context, 1)
	client := &Client{openSwitch: func(c context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		gotCh <- c
		<-c.Done()
		return c, nil, c.Err()
	}}
	sw := &clientSwitch{c: client, s: &Session{}, ctx: ctx, cfg: &vless.Switch{TimeoutMs: 100}}
	start := time.Now()
	if _, err := sw.open(make([]byte, 8)); err == nil {
		t.Fatal("open succeeded after timeout")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("open did not respect the timeout")
	}
	got := <-gotCh
	if got == nil || got.Err() == nil {
		t.Fatal("dial context was not canceled")
	}
}
