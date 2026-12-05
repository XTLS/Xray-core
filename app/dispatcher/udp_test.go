package dispatcher

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type portRoute struct {
	routing.Context
	tag string
}

func (r portRoute) GetOutboundGroupTags() []string { return nil }
func (r portRoute) GetOutboundTag() string         { return r.tag }
func (r portRoute) GetRuleTag() string             { return "" }

type portRouter struct{ routing.DefaultRouter }

func (portRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	switch {
	case ctx.GetProtocol() == "bittorrent":
		return portRoute{ctx, "bt"}, nil
	case ctx.GetTargetPort() == 53:
		return portRoute{ctx, "dns"}, nil
	}
	return portRoute{ctx, "proxy"}, nil
}

type echoHandler struct {
	outbound.Handler
	tag        string
	stripUDP   bool
	hold       chan struct{}
	mu         sync.Mutex
	dispatches int
	readErr    error
}

func (h *echoHandler) Tag() string { return h.tag }

func (h *echoHandler) Dispatch(ctx context.Context, link *transport.Link) {
	h.mu.Lock()
	h.dispatches++
	h.mu.Unlock()
	if h.hold != nil {
		<-h.hold
	}
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			h.mu.Lock()
			h.readErr = err
			h.mu.Unlock()
			break
		}
		for _, b := range mb {
			reply := buf.New()
			reply.WriteString(h.tag + ":" + b.String())
			if !h.stripUDP {
				reply.UDP = b.UDP
			}
			b.Release()
			if link.Writer.WriteMultiBuffer(buf.MultiBuffer{reply}) != nil {
				break
			}
		}
	}
	common.Close(link.Writer)
	common.Interrupt(link.Reader)
}

func (h *echoHandler) result() (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dispatches, h.readErr
}

type keepWriterHandler struct{ outbound.Handler }

func (keepWriterHandler) Tag() string { return "proxy" }

func (keepWriterHandler) Dispatch(ctx context.Context, link *transport.Link) {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		if err != nil {
			return
		}
	}
}

type idleHandler struct{ outbound.Handler }

func (idleHandler) Tag() string { return "proxy" }

func (idleHandler) Dispatch(ctx context.Context, link *transport.Link) {}

type earlyCloseHandler struct {
	outbound.Handler
	closed  chan struct{}
	packets chan int
}

func (earlyCloseHandler) Tag() string { return "proxy" }

func (h earlyCloseHandler) Dispatch(ctx context.Context, link *transport.Link) {
	common.Close(link.Writer)
	close(h.closed)
	n := 0
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		n += len(mb)
		buf.ReleaseMulti(mb)
		if err != nil {
			h.packets <- n
			return
		}
	}
}

type gate struct {
	entered, released chan struct{}
	enter, open       func()
}

func newGate() *gate {
	g := &gate{entered: make(chan struct{}), released: make(chan struct{})}
	g.enter = sync.OnceFunc(func() { close(g.entered) })
	g.open = sync.OnceFunc(func() { close(g.released) })
	return g
}

func (g *gate) wait() {
	g.enter()
	<-g.released
}

type blockingWriteWriter struct{ *gate }

func (w blockingWriteWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	w.wait()
	return io.ErrClosedPipe
}

func (w blockingWriteWriter) Close() error {
	w.open()
	return nil
}

type blockingCloseWriter struct{ *gate }

func (blockingCloseWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func (w blockingCloseWriter) Close() error {
	w.wait()
	return nil
}

func (w blockingCloseWriter) Interrupt() { w.open() }

type deferredCloseHandler struct {
	outbound.Handler
	parent   *gate
	replyErr chan error
	writer   chan buf.Writer
}

func (deferredCloseHandler) Tag() string { return "proxy" }

func (h deferredCloseHandler) Dispatch(ctx context.Context, link *transport.Link) {
	mb, _ := link.Reader.ReadMultiBuffer()
	buf.ReleaseMulti(mb)
	if h.replyErr != nil {
		reply := buf.New()
		reply.WriteString("blocked")
		go func() { h.replyErr <- link.Writer.WriteMultiBuffer(buf.MultiBuffer{reply}) }()
		<-h.parent.entered
	}
	go common.Close(link.Writer)
	if h.writer != nil {
		h.writer <- link.Writer
	}
	common.Interrupt(link.Reader)
}

type tagManager struct {
	outbound.Manager
	handlers map[string]outbound.Handler
}

func (m tagManager) GetHandler(tag string) outbound.Handler { return m.handlers[tag] }
func (m tagManager) GetDefaultHandler() outbound.Handler    { return m.handlers["proxy"] }

type scriptReader []buf.MultiBuffer

func (r *scriptReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if len(*r) == 0 {
		return buf.MultiBuffer{nil}, io.EOF
	}
	mb := (*r)[0]
	*r = (*r)[1:]
	return mb, nil
}

var (
	destA = net.UDPDestination(net.ParseAddress("1.1.1.1"), 443)
	destB = net.UDPDestination(net.ParseAddress("2.2.2.2"), 443)
	destR = net.UDPDestination(net.ParseAddress("10.0.0.53"), 53)
	destS = net.UDPDestination(net.ParseAddress("10.0.0.54"), 53)
)

func newUDPTest(t *testing.T, handlers ...outbound.Handler) (*DefaultDispatcher, context.Context) {
	m := tagManager{handlers: map[string]outbound.Handler{}}
	for _, h := range handlers {
		m.handlers[h.Tag()] = h
	}
	d := new(DefaultDispatcher)
	common.Must(d.Init(nil, m, portRouter{}, nil, nil))
	return d, session.ContextWithInbound(t.Context(), &session.Inbound{Tag: "in"})
}

func dispatchUDP(ctx context.Context, d *DefaultDispatcher, first net.Destination, reader buf.Reader, writer buf.Writer) chan error {
	done := make(chan error, 1)
	go func() { done <- d.DispatchLink(ctx, first, &transport.Link{Reader: reader, Writer: writer}) }()
	return done
}

func packet(dest net.Destination, payload []byte) buf.MultiBuffer {
	b := buf.New()
	b.Write(payload)
	b.UDP = &dest
	return buf.MultiBuffer{b}
}

func readReplies(t *testing.T, reader *pipe.Reader, n int) map[string]*net.Destination {
	t.Helper()
	replies := map[string]*net.Destination{}
	for len(replies) < n {
		mb, err := reader.ReadMultiBufferTimeout(5 * time.Second)
		if err != nil {
			t.Fatalf("replies %v: %v", replies, err)
		}
		for _, b := range mb {
			replies[b.String()] = b.UDP
			b.Release()
		}
	}
	return replies
}

func waitDone(t *testing.T, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		common.Must(err)
	case <-time.After(5 * time.Second):
		t.Fatal("DispatchLink did not return")
	}
}

func TestDispatchLinkRoutesEachUDPDestination(t *testing.T) {
	proxy, dnsOut := &echoHandler{tag: "proxy"}, &echoHandler{tag: "dns", stripUDP: true}
	d, ctx := newUDPTest(t, proxy, dnsOut)
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, destA, upReader, downWriter)
	for _, p := range []struct {
		dest    net.Destination
		payload string
	}{{destA, "a1"}, {destB, "b1"}, {destR, "r1"}, {destA, "a2"}} {
		common.Must(upWriter.WriteMultiBuffer(packet(p.dest, []byte(p.payload))))
	}
	replies := readReplies(t, downReader, 4)
	for reply, source := range map[string]net.Destination{"proxy:a1": destA, "proxy:b1": destB, "dns:r1": destR, "proxy:a2": destA} {
		if got, ok := replies[reply]; !ok || got == nil || *got != source {
			t.Fatalf("reply %q source = %v, want %v; replies %v", reply, got, source, replies)
		}
	}
	common.Must(upWriter.Close())
	waitDone(t, done)
	if n, _ := proxy.result(); n != 1 {
		t.Fatalf("proxy dispatches = %d, want 1", n)
	}
	if n, _ := dnsOut.result(); n != 1 {
		t.Fatalf("dns dispatches = %d, want 1", n)
	}
}

func TestDispatchLinkSniffsEachUDPDestination(t *testing.T) {
	proxy, bt := &echoHandler{tag: "proxy"}, &echoHandler{tag: "bt"}
	d, ctx := newUDPTest(t, proxy, bt)
	ctx = context.WithValue(ctx, core.XrayKey(1), new(core.Instance))
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{Enabled: true}})
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, destA, upReader, downWriter)
	utpSyn := make([]byte, 20)
	utpSyn[0] = 0x41
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	common.Must(upWriter.WriteMultiBuffer(packet(destB, utpSyn)))
	replies := readReplies(t, downReader, 2)
	common.Must(upWriter.Close())
	waitDone(t, done)
	for _, want := range []string{"proxy:a1", "bt:" + string(utpSyn)} {
		if _, ok := replies[want]; !ok {
			t.Fatalf("missing reply %q in %q", want, slices.Collect(maps.Keys(replies)))
		}
	}
}

func TestDispatchLinkSkipsNilBufferOnUDPEOF(t *testing.T) {
	d, ctx := newUDPTest(t, &echoHandler{tag: "proxy"})
	_, downWriter := pipe.New()
	waitDone(t, dispatchUDP(ctx, d, destA, &scriptReader{packet(destA, []byte("a1"))}, downWriter))
}

func TestDispatchLinkDropsEmptyUDPDatagram(t *testing.T) {
	dnsOut := &echoHandler{tag: "dns"}
	d, ctx := newUDPTest(t, &echoHandler{tag: "proxy"}, dnsOut)
	_, downWriter := pipe.New()
	reader := &scriptReader{packet(destR, nil), packet(destA, []byte("a1"))}
	waitDone(t, dispatchUDP(ctx, d, destA, reader, downWriter))
	if n, _ := dnsOut.result(); n != 0 {
		t.Fatalf("dns dispatches for an empty datagram = %d, want 0", n)
	}
}

func TestDispatchLinkReturnsWhenHandlerKeepsUDPWriter(t *testing.T) {
	d, ctx := newUDPTest(t, keepWriterHandler{})
	upReader, upWriter := pipe.New()
	_, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, destA, upReader, downWriter)
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	common.Must(upWriter.Close())
	waitDone(t, done)
}

func TestDispatchLinkUnblocksUDPReplyOnClose(t *testing.T) {
	parent := newGate()
	h := deferredCloseHandler{parent: parent, replyErr: make(chan error, 1)}
	d, ctx := newUDPTest(t, h)
	upReader, upWriter := pipe.New()
	done := dispatchUDP(ctx, d, destA, upReader, blockingWriteWriter{parent})
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	select {
	case err := <-h.replyErr:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("blocked reply error = %v, want %v", err, io.ErrClosedPipe)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reply write stayed blocked after the handler closed its writer")
	}
	upWriter.Close()
	waitDone(t, done)
}

func TestDispatchLinkInterruptsPendingUDPClose(t *testing.T) {
	parent := newGate()
	h := deferredCloseHandler{parent: parent, writer: make(chan buf.Writer, 1)}
	d, ctx := newUDPTest(t, h)
	upReader, upWriter := pipe.New()
	done := dispatchUDP(ctx, d, destA, upReader, blockingCloseWriter{parent})
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	writer := <-h.writer
	<-parent.entered
	common.Interrupt(writer)
	select {
	case <-parent.released:
	case <-time.After(5 * time.Second):
		t.Fatal("Interrupt() did not reach the inbound writer during a pending Close()")
	}
	upWriter.Close()
	waitDone(t, done)
}

func TestDispatchLinkStopsUDPRoutesAfterReturn(t *testing.T) {
	dnsOut := &echoHandler{tag: "dns"}
	d, ctx := newUDPTest(t, idleHandler{}, dnsOut)
	upReader, upWriter := pipe.New()
	_, downWriter := pipe.New()
	waitDone(t, dispatchUDP(ctx, d, destA, upReader, downWriter))
	upWriter.WriteMultiBuffer(packet(destR, []byte("r1")))
	time.Sleep(100 * time.Millisecond)
	if n, _ := dnsOut.result(); n != 0 {
		t.Fatalf("dns dispatches after DispatchLink returned = %d, want 0", n)
	}
	upWriter.Close()
}

func TestDispatchLinkRetiresUDPRouteOfReturnedHandler(t *testing.T) {
	dnsOut := &echoHandler{tag: "dns"}
	d, ctx := newUDPTest(t, idleHandler{}, dnsOut)
	ctx = policy.ContextWithBufferPolicy(ctx, policy.Buffer{PerConnection: 0})
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, destR, upReader, downWriter)
	for _, p := range []struct {
		dest    net.Destination
		payload string
	}{{destR, "r1"}, {destA, "a1"}, {destA, "a2"}, {destA, "a3"}, {destS, "s1"}} {
		common.Must(upWriter.WriteMultiBuffer(packet(p.dest, []byte(p.payload))))
	}
	replies := readReplies(t, downReader, 2)
	if replies["dns:s1"] == nil || *replies["dns:s1"] != destS {
		t.Fatalf("replies %v, want dns:s1 from %v", replies, destS)
	}
	upWriter.Close()
	waitDone(t, done)
}

func TestDispatchLinkKeepsUDPInputAfterReplyClose(t *testing.T) {
	h := earlyCloseHandler{closed: make(chan struct{}), packets: make(chan int, 1)}
	d, ctx := newUDPTest(t, h)
	upReader, upWriter := pipe.New()
	_, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, destA, upReader, downWriter)
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	<-h.closed
	upWriter.WriteMultiBuffer(packet(destA, []byte("a2")))
	upWriter.Close()
	waitDone(t, done)
	if n := <-h.packets; n != 2 {
		t.Fatalf("route received %d packets after its reply closed, want 2", n)
	}
}

func TestDispatchLinkInterruptsUDPRoutesOnAbort(t *testing.T) {
	proxy := &echoHandler{tag: "proxy"}
	d, ctx := newUDPTest(t, proxy)
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, destA, upReader, downWriter)
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	readReplies(t, downReader, 1)
	upWriter.Interrupt()
	waitDone(t, done)
	if _, err := proxy.result(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("route read error = %v, want %v", err, io.ErrClosedPipe)
	}
}

func TestDispatchLinkKeepsUDPBackpressure(t *testing.T) {
	proxy := &echoHandler{tag: "proxy", hold: make(chan struct{})}
	d, ctx := newUDPTest(t, proxy)
	ctx = policy.ContextWithBufferPolicy(ctx, policy.Buffer{PerConnection: 0})
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, destA, upReader, downWriter)
	for _, p := range []string{"a1", "a2", "a3"} {
		common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte(p))))
	}
	time.Sleep(100 * time.Millisecond)
	close(proxy.hold)
	readReplies(t, downReader, 3)
	common.Must(upWriter.Close())
	waitDone(t, done)
}

type recordWriter struct {
	mu     sync.Mutex
	ends   []string
	closed chan struct{}
	wrote  chan struct{}
}

func newRecordWriter() *recordWriter {
	return &recordWriter{closed: make(chan struct{}), wrote: make(chan struct{}, 1)}
}

func (w *recordWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	select {
	case w.wrote <- struct{}{}:
	default:
	}
	return nil
}

func (w *recordWriter) end(how string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ends = append(w.ends, how)
	if len(w.ends) == 1 {
		close(w.closed)
	}
}

func (w *recordWriter) Close() error {
	w.end("close")
	return nil
}

func (w *recordWriter) Interrupt() { w.end("interrupt") }

type closeThenInterruptHandler struct{ outbound.Handler }

func (closeThenInterruptHandler) Tag() string { return "proxy" }

func (closeThenInterruptHandler) Dispatch(ctx context.Context, link *transport.Link) {
	common.Close(link.Writer)
	common.Interrupt(link.Writer)
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		if err != nil {
			return
		}
	}
}

type failHandler struct {
	outbound.Handler
	failed chan struct{}
}

func (failHandler) Tag() string { return "proxy" }

func (h failHandler) Dispatch(ctx context.Context, link *transport.Link) {
	common.Interrupt(link.Writer)
	close(h.failed)
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		if err != nil {
			common.Interrupt(link.Writer)
			return
		}
	}
}

type countingRouter struct {
	portRouter
	picks atomic.Int32
}

func (r *countingRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	r.picks.Add(1)
	return r.portRouter.PickRoute(ctx)
}

type afterReturnReader struct {
	returned chan struct{}
	drained  chan struct{}
	next     buf.MultiBuffer
}

func (r *afterReturnReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	<-r.returned
	if r.next == nil {
		close(r.drained)
		return nil, io.EOF
	}
	mb := r.next
	r.next = nil
	return mb, nil
}

func TestDispatchLinkClosesUDPWriterWhenRepliesEnd(t *testing.T) {
	h := earlyCloseHandler{closed: make(chan struct{}), packets: make(chan int, 1)}
	d, ctx := newUDPTest(t, h)
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, destA, upReader, downWriter)
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	if _, err := downReader.ReadMultiBufferTimeout(time.Second); !errors.Is(err, io.EOF) {
		t.Fatalf("inbound writer read = %v, want %v while the handler still reads", err, io.EOF)
	}
	upWriter.Close()
	waitDone(t, done)
}

func TestDispatchLinkKeepsUDPInterruptAfterReplyClose(t *testing.T) {
	d, ctx := newUDPTest(t, closeThenInterruptHandler{})
	upReader, upWriter := pipe.New()
	parent := newRecordWriter()
	done := dispatchUDP(ctx, d, destA, upReader, parent)
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	upWriter.Close()
	waitDone(t, done)
	parent.mu.Lock()
	defer parent.mu.Unlock()
	if !slices.Contains(parent.ends, "interrupt") {
		t.Fatalf("inbound writer ends = %v, want an interrupt", parent.ends)
	}
}

func TestDispatchLinkKeepsUDPCloseAfterFailedRoute(t *testing.T) {
	proxy, dnsOut := failHandler{failed: make(chan struct{})}, &echoHandler{tag: "dns"}
	d, ctx := newUDPTest(t, proxy, dnsOut)
	upReader, upWriter := pipe.New()
	parent := newRecordWriter()
	done := dispatchUDP(ctx, d, destR, upReader, parent)
	common.Must(upWriter.WriteMultiBuffer(packet(destR, []byte("r1"))))
	<-parent.wrote
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	<-proxy.failed
	upWriter.Close()
	waitDone(t, done)
	<-parent.closed
	parent.mu.Lock()
	defer parent.mu.Unlock()
	if !slices.Equal(parent.ends, []string{"close"}) {
		t.Fatalf("inbound writer ends = %v, want [close]", parent.ends)
	}
}

func TestDispatchLinkSkipsRoutingAfterReturn(t *testing.T) {
	m := tagManager{handlers: map[string]outbound.Handler{"proxy": idleHandler{}, "dns": &echoHandler{tag: "dns"}}}
	router := new(countingRouter)
	d := new(DefaultDispatcher)
	common.Must(d.Init(nil, m, router, nil, nil))
	ctx := session.ContextWithInbound(t.Context(), &session.Inbound{Tag: "in"})
	reader := &afterReturnReader{returned: make(chan struct{}), drained: make(chan struct{}), next: packet(destR, []byte("r1"))}
	_, downWriter := pipe.New()
	waitDone(t, dispatchUDP(ctx, d, destA, reader, downWriter))
	close(reader.returned)
	<-reader.drained
	if n := router.picks.Load(); n != 1 {
		t.Fatalf("route picks = %d, want 1", n)
	}
}
