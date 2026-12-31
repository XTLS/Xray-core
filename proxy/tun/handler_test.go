package tun

import (
	"bytes"
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/localdns"
	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core/runtime"
)

type testCounter struct {
	value int64
}

func (c *testCounter) Value() int64 {
	return atomic.LoadInt64(&c.value)
}

func (c *testCounter) Set(value int64) int64 {
	return atomic.SwapInt64(&c.value, value)
}

func (c *testCounter) Add(value int64) int64 {
	return atomic.AddInt64(&c.value, value) - value
}

type testConn struct {
	reader *bytes.Reader
	writer bytes.Buffer
}

func newTestConn(input []byte) *testConn {
	return &testConn{reader: bytes.NewReader(input)}
}

func (c *testConn) Read(payload []byte) (int, error) {
	return c.reader.Read(payload)
}

func (c *testConn) Write(payload []byte) (int, error) {
	return c.writer.Write(payload)
}

func (c *testConn) Close() error {
	return nil
}

func (c *testConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1080}
}

func (c *testConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 12345}
}

func (c *testConn) SetDeadline(time.Time) error {
	return nil
}

func (c *testConn) SetReadDeadline(time.Time) error {
	return nil
}

func (c *testConn) SetWriteDeadline(time.Time) error {
	return nil
}

type testDispatcher struct {
	writePayload []byte
	readBytes    int32
}

func (d *testDispatcher) Start() error {
	return nil
}

func (d *testDispatcher) Close() error {
	return nil
}

func (d *testDispatcher) Dispatch(context.Context, xnet.Destination) (*buf.Link, error) {
	return nil, nil
}

func (d *testDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *buf.Link) error {
	mb, err := link.Reader.ReadMultiBuffer()
	if err != nil {
		return err
	}
	atomic.StoreInt32(&d.readBytes, mb.Len())
	buf.ReleaseMulti(mb)

	return link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(d.writePayload)})
}

func TestHandlerFlowAdmission(t *testing.T) {
	dest := xnet.TCPDestination(xnet.LocalHostIP, 443)
	run := func(h *Handler, wantDispatched bool) (xnet.Destination, xnet.Destination) {
		t.Helper()
		conn := &closableConn{testConn: newTestConn([]byte("hi"))}
		dispatcher := &testDispatcher{writePayload: []byte("ok")}
		h.dispatcher = dispatcher
		h.HandleConnection(conn, dest)
		if dispatched := atomic.LoadInt32(&dispatcher.readBytes) > 0; dispatched != wantDispatched {
			t.Fatalf("dispatched=%v, want %v", dispatched, wantDispatched)
		}
		if got := atomic.LoadInt32(&conn.closed); got != 1 {
			t.Fatalf("connection closed %d times, want 1", got)
		}
		return xnet.DestinationFromAddr(conn.RemoteAddr()), dest
	}

	h1 := &Handler{ctx: t.Context(), config: &Config{}}
	h2 := &Handler{ctx: t.Context(), config: &Config{}}

	run(h1, true)

	var allowed bool
	var calls int
	var gotSrc, gotDst xnet.Destination
	h1.SetFlowAdmission(func(src, dst xnet.Destination) bool {
		calls++
		gotSrc, gotDst = src, dst
		return allowed
	})
	for i, allow := range []bool{false, true, false} {
		allowed = allow
		wantSrc, wantDst := run(h1, allow)
		if calls != i+1 {
			t.Fatalf("callback calls=%d, want %d", calls, i+1)
		}
		if gotSrc != wantSrc || gotDst != wantDst {
			t.Fatalf("admit got (%v, %v), want (%v, %v)", gotSrc, gotDst, wantSrc, wantDst)
		}
	}

	// Hook on h1 must not affect another TUN handler instance.
	run(h2, true)
	if calls != 3 {
		t.Fatalf("h1 callback invoked for h2: calls=%d, want 3", calls)
	}

	h1.SetFlowAdmission(nil)
	run(h1, true)
}

// closableConn is a connection that is its own writer, as the ones of the stack are
type closableConn struct {
	*testConn
	closed int32
}

func (c *closableConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func (c *closableConn) Close() error {
	atomic.AddInt32(&c.closed, 1)
	return nil
}

// closingDispatcher does what an outbound does when the other side has no more to send
type closingDispatcher struct {
	testDispatcher
	conn   *closableConn
	closed int32
}

func (d *closingDispatcher) DispatchLink(_ context.Context, _ xnet.Destination, link *buf.Link) error {
	common.Close(link.Writer)
	d.closed = atomic.LoadInt32(&d.conn.closed)
	return nil
}

func TestHandlerClosesTunConnectionWhenBothSidesAreDone(t *testing.T) {
	conn := &closableConn{testConn: newTestConn(nil)}
	dispatcher := &closingDispatcher{conn: conn}
	handler := &Handler{
		ctx:        context.Background(),
		config:     &Config{},
		dispatcher: dispatcher,
	}
	handler.HandleConnection(conn, xnet.TCPDestination(xnet.LocalHostIP, 443))

	if dispatcher.closed != 0 {
		t.Fatal("the connection was closed with its writer, while the system may still be sending")
	}
	if got := atomic.LoadInt32(&conn.closed); got != 1 {
		t.Fatalf("connection closed %d times, want 1", got)
	}
}

func TestHandlerCountsTunConnectionTraffic(t *testing.T) {
	uplinkCounter := new(testCounter)
	downlinkCounter := new(testCounter)
	dispatcher := &testDispatcher{writePayload: []byte("downlink")}
	conn := newTestConn([]byte("uplink"))

	handler := &Handler{
		ctx:             context.Background(),
		config:          &Config{},
		dispatcher:      dispatcher,
		uplinkCounter:   uplinkCounter,
		downlinkCounter: downlinkCounter,
	}
	handler.HandleConnection(conn, xnet.TCPDestination(xnet.LocalHostIP, 443))

	if got := uplinkCounter.Value(); got != int64(len("uplink")) {
		t.Fatalf("unexpected uplink counter: got %d, want %d", got, len("uplink"))
	}
	if got := downlinkCounter.Value(); got != int64(len("downlink")) {
		t.Fatalf("unexpected downlink counter: got %d, want %d", got, len("downlink"))
	}
	if got := int(atomic.LoadInt32(&dispatcher.readBytes)); got != len("uplink") {
		t.Fatalf("dispatcher read unexpected bytes: got %d, want %d", got, len("uplink"))
	}
	if got := conn.writer.String(); got != "downlink" {
		t.Fatalf("connection write mismatch: got %q, want %q", got, "downlink")
	}
}

// a dispatcher that only returns when its context ends
type blockingDispatcher struct {
	testDispatcher
	entered chan struct{}
}

func (d *blockingDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *buf.Link) error {
	close(d.entered)
	<-ctx.Done()
	return ctx.Err()
}

// Closing the handler must end a dispatch that is not reading its connection: the handler's context
// is detached from the instance's, so Close is what cancels it
func TestHandlerCloseCancelsDispatches(t *testing.T) {
	dispatcher := &blockingDispatcher{entered: make(chan struct{})}
	handler := &Handler{config: &Config{}, dispatcher: dispatcher}
	handler.ctx, handler.cancel = context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		handler.HandleConnection(newTestConn(nil), xnet.TCPDestination(xnet.LocalHostIP, 443))
		close(done)
	}()
	<-dispatcher.entered
	if err := handler.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dispatch still running after Close")
	}
}

func TestInitRetainsDNSDependenciesForStartup(t *testing.T) {
	instance := runtime.NewInstance(t.Context())
	t.Cleanup(func() { _ = instance.Close() })
	instance.Policy = new(policy.Instance)
	client := localdns.New()
	instance.DNS = client

	ctx := proxyman.ContextWithHandler(instance.Ctx, new(proxyman.AlwaysOnInboundHandler))
	handler, err := New(ctx, new(Config))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(handler.cancel)
	if got := runtime.MustFromContext(handler.ctx).DNS; got != client {
		t.Fatalf("startup DNS client = %v, want %v", got, client)
	}
}
