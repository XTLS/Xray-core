package multiplex

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/proxy/vless"
)

func waitUntil(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func pluxTestConfig(connections uint32, maxPacketBytes uint32, idleMs uint32) *vless.Multiplex {
	enabled := true
	cfg := &vless.Multiplex{
		MaxInnerConns: 8,
		MaxReuseTimes: 1024,
		Plux: &vless.Plux{
			Enabled:         &enabled,
			Connections:     connections,
			DedupWindow:     64,
			QueuePackets:    16,
			IdleTimeoutMs:   idleMs,
			RetryIntervalMs: 50,
			MaxPacketBytes:  maxPacketBytes,
		},
	}
	normalized, err := cfg.NormalizeConfig()
	if err != nil {
		panic(err)
	}
	return normalized
}

type testCountingWriter struct {
	*testCloseWriter
	count *atomic.Int32
}

func (w *testCountingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.count.Add(1)
	return w.testCloseWriter.WriteMultiBuffer(mb)
}

func testCountingLinkPair(writes *atomic.Int32) (*buf.Link, *buf.Link) {
	aR, aW := pipe.New(pipe.WithSizeLimit(4 << 20))
	bR, bW := pipe.New(pipe.WithSizeLimit(4 << 20))
	server := &buf.Link{Reader: aR, Writer: bW}
	client := &buf.Link{
		Reader: bR,
		Writer: &testCountingWriter{testCloseWriter: &testCloseWriter{aW}, count: writes},
	}
	return server, client
}

type pluxPacketLog struct {
	mu      sync.Mutex
	packets []string
	calls   atomic.Int32
}

func (l *pluxPacketLog) add(s string) {
	l.mu.Lock()
	l.packets = append(l.packets, s)
	l.mu.Unlock()
	l.calls.Add(1)
}

func (l *pluxPacketLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.packets...)
}

func pluxTestDispatch(log *pluxPacketLog, closeOn string, respond func(string) []string) func(context.Context, net.Destination, *buf.Link) error {
	return func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			if len(mb) != 0 {
				var payloads []string
				for _, b := range mb {
					if b != nil {
						payloads = append(payloads, string(b.Bytes()))
					}
				}
				buf.ReleaseMulti(mb)
				for _, p := range payloads {
					log.add(p)
					responses := respond(p)
					for _, resp := range responses {
						ob := buf.NewWithSize(int32(len(resp)))
						if _, werr := ob.Write([]byte(resp)); werr != nil {
							ob.Release()
							return werr
						}
						if werr := link.Writer.WriteMultiBuffer(buf.MultiBuffer{ob}); werr != nil {
							return werr
						}
					}
					if closeOn != "" && p == closeOn {
						return nil
					}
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
}

type pluxTestEnv struct {
	ctx       context.Context
	serverCtx context.Context
	app       *testApp
	client    *Client
	log       *pluxPacketLog
	opened    atomic.Int32
	writes    atomic.Int32
	mu        sync.Mutex
	servers   []*buf.Link
}

func newPluxTestEnv(t *testing.T, userID string, target net.Destination, cfg *vless.Multiplex, closeOn string, respond func(string) []string) *pluxTestEnv {
	t.Helper()
	env := &pluxTestEnv{
		ctx:       testClientUDPContext(target),
		serverCtx: testServerContext(t, userID),
		app:       newTestApp(),
		log:       &pluxPacketLog{},
	}
	t.Cleanup(env.app.cleanup)
	dispatch := pluxTestDispatch(env.log, closeOn, respond)
	open := func(ctx context.Context) (context.Context, *buf.Link, error) {
		srv, cli := testCountingLinkPair(&env.writes)
		env.mu.Lock()
		env.servers = append(env.servers, srv)
		env.mu.Unlock()
		env.opened.Add(1)
		NewSwitchServerWorker(env.serverCtx, dispatch, srv)
		return ctx, cli, nil
	}
	env.client = NewSwitchClient(env.ctx, cfg, "", open, func(ctx context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		return nil, nil, fmt.Errorf("PLUX must not open a dedicated payload connection")
	})
	return env
}

func (env *pluxTestEnv) serversSnapshot() []*buf.Link {
	env.mu.Lock()
	defer env.mu.Unlock()
	return append([]*buf.Link(nil), env.servers...)
}

func TestPluxRedundancyDedupAndServerClose(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	cfg := pluxTestConfig(2, 8192, 60000)
	env := newPluxTestEnv(t, testUserID, target, cfg, "close", func(p string) []string {
		return []string{p}
	})

	done := make(chan error, 1)
	go func() {
		_, err := env.client.Dispatch(env.ctx, env.app.link)
		done <- err
	}()

	waitUntil(t, 3*time.Second, "two PLUX carriers", func() bool { return env.opened.Load() == 2 })

	if err := env.app.write("hello"); err != nil {
		t.Fatal(err)
	}
	env.app.waitData(t, "hello", 5*time.Second)
	env.app.expectNoData(t, 100*time.Millisecond)
	if got := env.log.calls.Load(); got != 1 {
		t.Fatalf("server dispatched %d packets for duplicated request, want 1 (%v)", got, env.log.all())
	}
	if got := env.writes.Load(); got < 2 {
		t.Fatalf("client wrote %d frames on wire, want at least 2 redundant copies", got)
	}

	if err := env.app.write("world"); err != nil {
		t.Fatal(err)
	}
	env.app.waitData(t, "world", 5*time.Second)
	env.app.expectNoData(t, 100*time.Millisecond)
	if got := env.log.calls.Load(); got != 2 {
		t.Fatalf("server dispatched %d packets, want 2", got)
	}

	if err := env.app.write("close"); err != nil {
		t.Fatal(err)
	}
	env.app.waitData(t, "close", 5*time.Second)
	env.app.expectNoData(t, 100*time.Millisecond)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("PLUX Dispatch returned %v, want nil on server close", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PLUX Dispatch did not return after server PluxClose")
	}
	if got := env.log.calls.Load(); got != 3 {
		t.Fatalf("server dispatched %d unique packets, want 3", got)
	}
	waitUntil(t, 3*time.Second, "server PLUX group cleanup", func() bool {
		pluxGroupsRegistry.Lock()
		defer pluxGroupsRegistry.Unlock()
		return len(pluxGroupsRegistry.groups) == 0
	})
}

func TestPluxCarrierReconnect(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("1.1.1.1"), 5353)
	cfg := pluxTestConfig(2, 8192, 60000)
	env := newPluxTestEnv(t, testUserID, target, cfg, "", func(p string) []string {
		return []string{"echo:" + p}
	})

	done := make(chan error, 1)
	go func() {
		_, err := env.client.Dispatch(env.ctx, env.app.link)
		done <- err
	}()
	waitUntil(t, 3*time.Second, "two PLUX carriers", func() bool { return env.opened.Load() == 2 })
	if err := env.app.write("one"); err != nil {
		t.Fatal(err)
	}
	env.app.waitData(t, "echo:one", 5*time.Second)

	servers := env.serversSnapshot()
	if len(servers) < 2 {
		t.Fatalf("captured %d server links, want 2", len(servers))
	}
	servers[0].Reader.(*pipe.Reader).Interrupt()
	servers[0].Writer.(*pipe.Writer).Interrupt()
	waitUntil(t, 3*time.Second, "PLUX carrier reconnect", func() bool { return env.opened.Load() >= 3 })

	if err := env.app.write("two"); err != nil {
		t.Fatal(err)
	}
	env.app.waitData(t, "echo:two", 5*time.Second)
	env.app.expectNoData(t, 100*time.Millisecond)
	if got := env.log.calls.Load(); got != 2 {
		t.Fatalf("server dispatched %d unique packets, want 2 (%v)", got, env.log.all())
	}

	before := env.writes.Load()
	if err := env.app.write("three"); err != nil {
		t.Fatal(err)
	}
	env.app.waitData(t, "echo:three", 5*time.Second)
	env.app.expectNoData(t, 100*time.Millisecond)
	if got := env.writes.Load() - before; got < 2 {
		t.Fatalf("reconnected group wrote %d frames for one datagram, want 2 carriers", got)
	}
	if got := env.log.calls.Load(); got != 3 {
		t.Fatalf("server dispatched %d unique packets, want 3", got)
	}

	if err := env.app.closeInput(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("PLUX Dispatch returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PLUX Dispatch did not finish after input EOF")
	}
}

func TestPluxClientIdleTimeout(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("9.9.9.9"), 53)
	cfg := pluxTestConfig(2, 8192, 150)
	env := newPluxTestEnv(t, testUserID, target, cfg, "", func(p string) []string { return []string{p} })

	done := make(chan error, 1)
	go func() {
		_, err := env.client.Dispatch(env.ctx, env.app.link)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("idle PLUX Dispatch returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PLUX idle timeout did not end Dispatch")
	}
	if got := env.log.calls.Load(); got != 0 {
		t.Fatalf("server dispatched %d packets while idle, want 0", got)
	}
	opened := env.opened.Load()
	time.Sleep(200 * time.Millisecond)
	if after := env.opened.Load(); after != opened {
		t.Fatalf("carriers kept reopening after idle stop: %d -> %d", opened, after)
	}
}

func TestPluxMaxPacketBytesDropsOversized(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("4.4.4.4"), 53)
	cfg := pluxTestConfig(2, 64, 60000)
	env := newPluxTestEnv(t, testUserID, target, cfg, "", func(p string) []string {
		if p == "make-big" {
			return []string{fmt.Sprintf("%0100d", 0)}
		}
		return []string{p}
	})

	done := make(chan error, 1)
	go func() {
		_, err := env.client.Dispatch(env.ctx, env.app.link)
		done <- err
	}()
	waitUntil(t, 3*time.Second, "two PLUX carriers", func() bool { return env.opened.Load() == 2 })

	if err := env.app.write(stringsRepeat("A", 100)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if got := env.log.calls.Load(); got != 0 {
		t.Fatalf("oversized request reached server %d times", got)
	}

	if err := env.app.write("make-big"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 3*time.Second, "make-big dispatched", func() bool { return env.log.calls.Load() == 1 })
	env.app.expectNoData(t, 150*time.Millisecond)

	if err := env.app.write("ping"); err != nil {
		t.Fatal(err)
	}
	env.app.waitData(t, "ping", 5*time.Second)
	if got := env.log.calls.Load(); got != 2 {
		t.Fatalf("server dispatched %d packets, want 2", got)
	}
	select {
	case err := <-done:
		t.Fatalf("PLUX Dispatch ended early: %v", err)
	default:
	}
	if err := env.app.closeInput(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("PLUX Dispatch returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PLUX Dispatch did not finish after input EOF")
	}
}

func TestPluxKeepaliveAndCloseDoNotCreateFlow(t *testing.T) {
	serverCtx := testServerContext(t, testUserID)
	var dispatched atomic.Int32
	dispatch := func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		dispatched.Add(1)
		return nil
	}
	srv, cli := testLinkPair()
	worker := NewSwitchServerWorker(serverCtx, dispatch, srv)
	defer worker.Close()

	target := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	global := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	group := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}

	writeRaw := func(frame []byte) {
		b := buf.NewWithSize(int32(len(frame)) + 16)
		if _, err := b.Write(frame); err != nil {
			b.Release()
			t.Fatal(err)
		}
		if err := cli.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
	}

	keepalive, err := encodePluxKeepalive(target, global, group)
	if err != nil {
		t.Fatal(err)
	}
	writeRaw(keepalive)
	closeFrame, err := encodePluxClose(target, global, group)
	if err != nil {
		t.Fatal(err)
	}
	writeRaw(closeFrame)
	time.Sleep(150 * time.Millisecond)
	if got := dispatched.Load(); got != 0 {
		t.Fatalf("keepalive/close without group created %d backend flows", got)
	}
	userKey, ok := pluxUserKey(serverCtx)
	if !ok {
		t.Fatal("test server context has no VLESS user")
	}
	key := pluxKey{user: userKey, globalID: global, groupID: group}
	pluxGroupsRegistry.Lock()
	_, exists := pluxGroupsRegistry.groups[key]
	n := len(pluxGroupsRegistry.groups)
	pluxGroupsRegistry.Unlock()
	if exists {
		t.Fatal("keepalive/close created a PLUX group for this key")
	}
	t.Logf("registry has %d groups from other tests; test key absent", n)
}

func TestPluxAuthIsolationAndGroupKeys(t *testing.T) {
	ctxA := testServerContext(t, testUserID)
	ctxB := testServerContext(t, "27848739-7e62-4138-9fd3-098a63964b6c")
	meta := &FrameMetadata{
		SessionStatus: SessionStatusPlux,
		Option:        OptionData,
		Target:        net.UDPDestination(net.ParseAddress("8.8.8.8"), 53),
		GlobalID:      [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		GroupID:       [8]byte{9, 8, 7, 6, 5, 4, 3, 2},
	}
	gA, err := pluxGroupFor(ctxA, nil, meta)
	if err != nil {
		t.Fatal(err)
	}
	defer gA.closeWithError(nil)
	gA2, err := pluxGroupFor(ctxA, nil, meta)
	if err != nil || gA2 != gA {
		t.Fatalf("same user/group returned %p, %v; want %p", gA2, err, gA)
	}
	gB, err := pluxGroupFor(ctxB, nil, meta)
	if err != nil {
		t.Fatal(err)
	}
	defer gB.closeWithError(nil)
	if gB == gA {
		t.Fatal("different VLESS users shared a PLUX group")
	}
	meta2 := *meta
	meta2.GroupID = [8]byte{1, 1, 1, 1, 1, 1, 1, 1}
	gGroup, err := pluxGroupFor(ctxA, nil, &meta2)
	if err != nil {
		t.Fatal(err)
	}
	defer gGroup.closeWithError(nil)
	if gGroup == gA {
		t.Fatal("different group IDs shared a PLUX group")
	}
	meta3 := *meta
	meta3.GlobalID = [8]byte{2, 2, 2, 2, 2, 2, 2, 2}
	gGlobal, err := pluxGroupFor(ctxA, nil, &meta3)
	if err != nil {
		t.Fatal(err)
	}
	defer gGlobal.closeWithError(nil)
	if gGlobal == gA {
		t.Fatal("different XUDP GlobalIDs shared a PLUX group")
	}

	unauth := context.Background()
	if g, err := pluxGroupFor(unauth, nil, meta); err == nil || g != nil {
		t.Fatalf("unauthenticated context created group %v, %v", g, err)
	}
}

func TestPluxDedupWindowAndQueueBounds(t *testing.T) {
	g := &pluxGroup{cfg: &vless.Plux{DedupWindow: 8}, seen: make(map[uint64]struct{})}
	for seq := uint64(1); seq <= 10; seq++ {
		if !g.acceptSeq(seq) {
			t.Fatalf("seq %d rejected as duplicate", seq)
		}
	}
	if !g.acceptSeq(2) {
		t.Fatal("seq 2 should have been evicted from an 8-entry window")
	}
	if g.acceptSeq(10) {
		t.Fatal("seq 10 should still be tracked and deduplicated")
	}

	qg := &pluxGroup{ctx: context.Background(), cfg: &vless.Plux{QueuePackets: 1}}
	c := &pluxCarrier{queue: make(chan pluxFrame, 1)}
	c.enqueue(qg, []byte{1})
	c.enqueue(qg, []byte{2})
	if got := qg.pending.Load(); got != 1 {
		t.Fatalf("pending = %d after queue overflow, want 1", got)
	}
	select {
	case <-c.queue:
	default:
		t.Fatal("first queued frame missing")
	}
	if got := qg.pending.Load(); got != 1 {
		t.Fatalf("pending changed after receiving frame: %d", got)
	}
}

func stringsRepeat(s string, n int) string {
	out := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}

func TestPluxZeroLengthDatagram(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	cfg := pluxTestConfig(2, 8192, 60000)
	env := newPluxTestEnv(t, testUserID, target, cfg, "", func(p string) []string {
		if p == "" {
			return []string{"x"}
		}
		return []string{p}
	})
	done := make(chan error, 1)
	go func() {
		_, err := env.client.Dispatch(env.ctx, env.app.link)
		done <- err
	}()
	waitUntil(t, 3*time.Second, "PLUX carriers", func() bool { return env.opened.Load() == 2 })
	if err := env.app.write("hello"); err != nil {
		t.Fatal(err)
	}
	env.app.waitData(t, "hello", 5*time.Second)

	env.client.plux.mu.Lock()
	var g *pluxGroup
	for _, group := range env.client.plux.groups {
		g = group
		break
	}
	env.client.plux.mu.Unlock()
	if g == nil {
		t.Fatal("missing client group")
	}
	g.sendMultiBuffer(buf.MultiBuffer{buf.New()})
	env.app.waitData(t, "x", 5*time.Second)
	if got := env.log.all(); len(got) != 2 || got[1] != "" {
		t.Fatalf("server received %q, want a normal datagram and one empty datagram", got)
	}
	_ = env.app.closeInput()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Dispatch returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Dispatch did not finish")
	}
}

func TestPluxSharedCarriersAcrossGroups(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	cfg := pluxTestConfig(2, 8192, 60000)
	env := newPluxTestEnv(t, testUserID, target, cfg, "", func(p string) []string {
		return []string{p}
	})
	second := newTestApp()
	t.Cleanup(second.cleanup)

	firstDone := make(chan error, 1)
	go func() {
		_, err := env.client.Dispatch(env.ctx, env.app.link)
		firstDone <- err
	}()
	waitUntil(t, 3*time.Second, "first group carriers", func() bool { return env.opened.Load() == 2 })

	secondDone := make(chan error, 1)
	go func() {
		_, err := env.client.Dispatch(env.ctx, second.link)
		secondDone <- err
	}()
	waitUntil(t, 3*time.Second, "second group", func() bool {
		env.client.plux.mu.Lock()
		n := len(env.client.plux.groups)
		env.client.plux.mu.Unlock()
		return n == 2
	})
	if got := env.opened.Load(); got != 2 {
		t.Fatalf("groups opened %d carriers, want the shared 2", got)
	}

	if err := env.app.write("one"); err != nil {
		t.Fatal(err)
	}
	env.app.waitData(t, "one", 5*time.Second)
	if err := second.write("two"); err != nil {
		t.Fatal(err)
	}
	second.waitData(t, "two", 5*time.Second)
	if got := env.opened.Load(); got != 2 {
		t.Fatalf("second group opened %d carriers, want 2", got)
	}

	_ = second.closeInput()
	_ = env.app.closeInput()
	for _, ch := range []chan error{firstDone, secondDone} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("Dispatch returned %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Dispatch did not finish")
		}
	}
}

func TestPluxServerTombstoneRejectsLateData(t *testing.T) {
	serverCtx := testServerContext(t, testUserID)
	var dispatched atomic.Int32
	dispatch := func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		dispatched.Add(1)
		<-ctx.Done()
		return nil
	}
	srv, cli := testLinkPair()
	worker := NewSwitchServerWorker(serverCtx, dispatch, srv)
	defer worker.Close()

	target := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	global := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	group := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}
	write := func(seq uint64, payload string) {
		frame, err := encodePluxFrame(SessionStatusPlux, target, global, group, seq, []byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		b := buf.NewWithSize(int32(len(frame)) + 16)
		if _, err := b.Write(frame); err != nil {
			b.Release()
			t.Fatal(err)
		}
		if err := cli.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
	}
	write(1, "a")
	waitUntil(t, 3*time.Second, "PLUX group", func() bool { return dispatched.Load() == 1 })

	user, _ := pluxUserKey(serverCtx)
	key := pluxKey{user: user, globalID: global, groupID: group}
	pluxGroupsRegistry.Lock()
	g := pluxGroupsRegistry.groups[key]
	pluxGroupsRegistry.Unlock()
	if g == nil {
		t.Fatal("missing server group")
	}
	g.closeWithError(nil)
	pluxGroupsRegistry.Lock()
	_, dead := pluxGroupsRegistry.dead[key]
	pluxGroupsRegistry.Unlock()
	if !dead {
		t.Fatal("closed group was not tombstoned")
	}

	write(2, "b")
	time.Sleep(150 * time.Millisecond)
	if got := dispatched.Load(); got != 1 {
		t.Fatalf("late data created %d backend flows, want 1", got)
	}
	pluxGroupsRegistry.Lock()
	_, exists := pluxGroupsRegistry.groups[key]
	pluxGroupsRegistry.Unlock()
	if exists {
		t.Fatal("late data resurrected a closed group")
	}
}

func TestPluxKeepaliveKeepsAllGroupsAlive(t *testing.T) {
	now := time.Now()
	target := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	cfg := pluxTestConfig(2, 8192, 60000)
	p := &pluxClient{cfg: cfg.Plux, groups: make(map[[8]byte]*pluxGroup)}
	for i := 0; i < 3; i++ {
		g := &pluxGroup{target: target, groupID: [8]byte{byte(i + 1)}, globalID: [8]byte{9}}
		g.ctx, g.cancel = context.WithCancel(context.Background())
		g.lastActivity.Store(now.Add(-time.Minute).UnixNano())
		p.groups[g.groupID] = g
	}
	frames := p.keepalives()
	if len(frames) != 3 {
		t.Fatalf("keepalives sent for %d groups, want 3", len(frames))
	}
	for _, g := range p.groups {
		g.cancel()
	}
}

func TestPluxLongDomainControlFrames(t *testing.T) {
	target := net.UDPDestination(net.DomainAddress(stringsRepeat("k", 255)), 5353)
	global := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	group := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}
	for _, status := range []SessionStatus{SessionStatusPlux, SessionStatusPluxClose} {
		var frame []byte
		var err error
		if status == SessionStatusPlux {
			frame, err = encodePluxKeepalive(target, global, group)
		} else {
			frame, err = encodePluxClose(target, global, group)
		}
		if err != nil {
			t.Fatalf("status %d: %v", status, err)
		}
		reader := bytes.NewReader(frame)
		var meta FrameMetadata
		if err := meta.Unmarshal(reader, false); err != nil {
			t.Fatalf("status %d decode: %v", status, err)
		}
		if meta.SessionStatus != status || meta.Target != target || meta.GlobalID != global || meta.GroupID != group || meta.PluxSeq != 0 {
			t.Fatalf("status %d metadata mismatch: %+v", status, meta)
		}
		if rest, err := io.ReadAll(reader); err != nil || len(rest) != 0 {
			t.Fatalf("status %d tail: %x, err = %v", status, rest, err)
		}
	}
}

func TestPluxEncodeLongDomainPayload(t *testing.T) {
	domain := stringsRepeat("a", 255)
	target := net.UDPDestination(net.DomainAddress(domain), 5353)
	global := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	group := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}
	for _, n := range []int{0, 700, 734, 735, 800, 896, 1024, 8192} {
		payload := bytes.Repeat([]byte{'z'}, n)
		frame, err := encodePluxFrame(SessionStatusPlux, target, global, group, 7, payload)
		if err != nil {
			t.Fatalf("payload %d: %v", n, err)
		}
		reader := bytes.NewReader(frame)
		var meta FrameMetadata
		if err := meta.Unmarshal(reader, false); err != nil {
			t.Fatalf("payload %d decode: %v", n, err)
		}
		if meta.Target != target || meta.GlobalID != global || meta.GroupID != group || meta.PluxSeq != 7 {
			t.Fatalf("payload %d metadata mismatch: %+v", n, meta)
		}
		rest, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("payload %d tail: %v", n, err)
		}
		if len(rest) != n+2 || binary.BigEndian.Uint16(rest[:2]) != uint16(n) || !bytes.Equal(rest[2:], payload) {
			t.Fatalf("payload %d tail length %d", n, len(rest))
		}
	}
}

func TestPluxLongDomainPacketRoundTrip(t *testing.T) {
	target := net.UDPDestination(net.DomainAddress(stringsRepeat("d", 255)), 5353)
	cfg := pluxTestConfig(2, 8192, 60000)
	env := newPluxTestEnv(t, testUserID, target, cfg, "", func(p string) []string {
		return []string{p}
	})
	done := make(chan error, 1)
	go func() {
		_, err := env.client.Dispatch(env.ctx, env.app.link)
		done <- err
	}()
	waitUntil(t, 3*time.Second, "two PLUX carriers", func() bool { return env.opened.Load() == 2 })

	payload := stringsRepeat("P", 800)
	b := buf.NewWithSize(int32(len(payload)))
	if _, err := b.WriteString(payload); err != nil {
		b.Release()
		t.Fatal(err)
	}
	if err := env.app.inW.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	env.app.waitData(t, payload, 5*time.Second)
	env.app.expectNoData(t, 100*time.Millisecond)
	if got := env.log.calls.Load(); got != 1 {
		t.Fatalf("server dispatched %d packets, want 1", got)
	}
	if err := env.app.closeInput(); err != nil {
		t.Fatal(err)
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
