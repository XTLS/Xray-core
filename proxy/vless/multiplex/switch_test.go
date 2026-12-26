package multiplex

import (
	"context"
	"encoding/binary"
	"fmt"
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

func resetSwitchTable(t *testing.T) {
	t.Helper()
	switchTable.Lock()
	switchTable.m = make(map[switchKey]*Session)
	switchTable.Unlock()
}

func tlsRecord(payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = tlsHandshake
	rec[1], rec[2] = 0x03, 0x03
	binary.BigEndian.PutUint16(rec[3:], uint16(len(payload)))
	copy(rec[5:], payload)
	return rec
}

func tlsServerHelloRecord(version uint16) []byte {
	ext := []byte{tlsExtVersions >> 8, tlsExtVersions, 0x00, 0x02, byte(version >> 8), byte(version)}
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 32)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x13, 0x01, 0x00)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	msg := []byte{tlsServerHello, 0x00, byte(len(body) >> 8), byte(len(body))}
	return tlsRecord(append(msg, body...))
}

func TestSwitchSniffServerHello(t *testing.T) {
	hello := tlsServerHelloRecord(tlsVersion13)
	var sn tlsSniff
	if sn.feed(hello[:4]) {
		t.Fatal("partial record header triggered")
	}
	if !sn.feed(hello[4:]) {
		t.Fatal("TLS 1.3 ServerHello not detected")
	}

	var old tlsSniff
	if old.feed(tlsServerHelloRecord(0x0303)) {
		t.Fatal("TLS 1.2 ServerHello triggered")
	}
	var app tlsSniff
	if app.feed([]byte{tlsApplication, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb}) {
		t.Fatal("application data triggered")
	}

	var split tlsSniff
	for i := 0; i < len(hello); i++ {
		hit := split.feed(hello[i : i+1])
		if hit && i != len(hello)-1 {
			t.Fatalf("triggered at byte %d of %d", i, len(hello))
		}
		if !hit && i == len(hello)-1 {
			t.Fatal("byte-wise feed missed ServerHello")
		}
	}
}

func TestSwitchTLS13UplinkMovesToDedicatedLink(t *testing.T) {
	resetSwitchTable(t)
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 443)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := (&vless.Multiplex{MaxInnerConns: 8, MaxReuseTimes: 1024}).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var dedicated, carried atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	accepted := make(chan error, 4)
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewSwitchServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, dest net.Destination) (context.Context, *buf.Link, error) {
		if dest != target {
			return nil, nil, fmt.Errorf("switch dialed %v", dest)
		}
		dedicated.Add(1)
		srv, cli := testCountingLinkPair(&carried)
		go func() { accepted <- AcceptSwitch(serverCtx, srv) }()
		return ctx, cli, nil
	})

	done := make(chan error, 1)
	go func() {
		_, err := client.Dispatch(ctx, app.link)
		done <- err
	}()

	hello := string(tlsServerHelloRecord(tlsVersion13))
	if err := app.write(hello); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, hello, 5*time.Second)
	waitUntil(t, 5*time.Second, "dedicated connection", func() bool { return dedicated.Load() == 1 })
	if got := carried.Load(); got != 0 {
		t.Fatalf("dedicated link carried %d frames before switching", got)
	}
	for i := 0; i < 8 && carried.Load() == 0; i++ {
		payload := fmt.Sprintf("chunk-%d|", i)
		if err := app.write(payload); err != nil {
			t.Fatal(err)
		}
		app.waitData(t, payload, 5*time.Second)
	}
	if carried.Load() == 0 {
		t.Fatal("uplink never reached the dedicated connection")
	}
	if err := app.write("after-switch"); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, "after-switch", 5*time.Second)

	_ = app.closeInput()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Dispatch returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not finish")
	}
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatalf("AcceptSwitch returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AcceptSwitch did not finish")
	}
}

func TestSwitchTLS12KeepsMux(t *testing.T) {
	resetSwitchTable(t)
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 443)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := (&vless.Multiplex{MaxInnerConns: 8, MaxReuseTimes: 1024}).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var dedicated atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewSwitchServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, dest net.Destination) (context.Context, *buf.Link, error) {
		dedicated.Add(1)
		return nil, nil, fmt.Errorf("no dedicated connection expected")
	})
	go func() { _, _ = client.Dispatch(ctx, app.link) }()

	payload := string(tlsServerHelloRecord(0x0303))
	if err := app.write(payload); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, payload, 5*time.Second)
	if err := app.write("hello"); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, "hello", 5*time.Second)
	if got := dedicated.Load(); got != 0 {
		t.Fatalf("opened %d dedicated connections for TLS 1.2", got)
	}
}

func TestSwitchMissingServerAckKeepsMux(t *testing.T) {
	resetSwitchTable(t)
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 443)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := (&vless.Multiplex{MaxInnerConns: 8, MaxReuseTimes: 1024}).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var dedicated atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, dest net.Destination) (context.Context, *buf.Link, error) {
		dedicated.Add(1)
		_, cli := testLinkPair()
		return ctx, cli, nil
	})
	go func() { _, _ = client.Dispatch(ctx, app.link) }()

	hello := string(tlsServerHelloRecord(tlsVersion13))
	if err := app.write(hello); err != nil {
		t.Fatal(err)
	}
	app.waitData(t, hello, 5*time.Second)
	waitUntil(t, 5*time.Second, "dedicated connection", func() bool { return dedicated.Load() == 1 })
	for i := 0; i < 4; i++ {
		payload := fmt.Sprintf("mux-%d|", i)
		if err := app.write(payload); err != nil {
			t.Fatal(err)
		}
		app.waitData(t, payload, 5*time.Second)
	}
}

func TestAcceptSwitchRejectsUnknownSession(t *testing.T) {
	resetSwitchTable(t)
	serverCtx := testServerContext(t, testUserID)
	srv, cli := testLinkPair()
	t.Cleanup(func() {
		common.Interrupt(srv.Reader)
		common.Interrupt(srv.Writer)
	})
	meta := FrameMetadata{SessionID: 4242, SessionStatus: SessionStatusKeep}
	meta.Option.Set(OptionData)
	frame := buf.New()
	if err := meta.WriteTo(frame); err != nil {
		t.Fatal(err)
	}
	frame.Advance(2)
	if _, err := frame.Write([]byte{0x00, 0x01, 'x'}); err != nil {
		t.Fatal(err)
	}
	if err := cli.Writer.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
		t.Fatal(err)
	}
	if err := AcceptSwitch(serverCtx, srv); err == nil {
		t.Fatal("accepted a switch frame without a registered session")
	}
}

func TestSwitchReleaseClosesPreparedLink(t *testing.T) {
	resetSwitchTable(t)
	serverCtx := testServerContext(t, testUserID)
	target := net.TCPDestination(net.DomainAddress("example.com"), 443)
	ctx, cancel := context.WithCancel(testClientTCPContext(target))
	defer cancel()

	cfg, err := (&vless.Multiplex{MaxInnerConns: 8, MaxReuseTimes: 1024}).NormalizeConfig()
	if err != nil {
		t.Fatal(err)
	}
	var dedicated atomic.Int32
	app := newTestApp()
	defer app.cleanup()
	dropped := make(chan error, 1)
	client := NewSwitchClient(ctx, cfg, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testLinkPair()
		NewSwitchServerWorker(serverCtx, testEchoDispatch, srv)
		return ctx, cli, nil
	}, func(ctx context.Context, dest net.Destination) (context.Context, *buf.Link, error) {
		dedicated.Add(1)
		srv, cli := testLinkPair()
		go func() {
			mb, err := srv.Reader.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			dropped <- err
		}()
		return ctx, cli, nil
	})
	done := make(chan error, 1)
	go func() {
		_, err := client.Dispatch(ctx, app.link)
		done <- err
	}()

	if err := app.write(string(tlsServerHelloRecord(tlsVersion13))); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "dedicated connection", func() bool { return dedicated.Load() == 1 })
	_ = app.closeInput()
	select {
	case err := <-dropped:
		if err == nil {
			t.Fatal("prepared link stayed open after session close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("prepared link was not released")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Dispatch returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not finish")
	}
}
