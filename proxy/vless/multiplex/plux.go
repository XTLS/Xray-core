package multiplex

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/proxy/vless"
)

// PLUX is frame-level UDP redundancy carried on XUDP/Mux control frames. It
// does not open extra TCP payload tunnels: each configured carrier is itself a
// Mux connection (or any other transport that carries a VLESS Mux link), and
// the same UDP datagram is replicated over those carriers with a stable group
// identity and sequence number.

const (
	pluxEmptyGroupGrace   = 60 * time.Second
	pluxServerIdlePeriod  = 10 * time.Minute
	pluxKeepalivePeriod   = 30 * time.Second
	pluxServerDedupWindow = 4096
	pluxMemberQueueSize   = 1024
	pluxFlushTimeout      = time.Second
)

type pluxClient struct {
	c   *Client
	cfg *vless.Plux
}

func copyPluxConfig(config *vless.Multiplex) *vless.Plux {
	p := &vless.Plux{}
	if config != nil && config.Plux != nil {
		src := config.Plux
		p.Enabled = src.Enabled
		p.Connections = src.Connections
		p.DedupWindow = src.DedupWindow
		p.QueuePackets = src.QueuePackets
		p.IdleTimeoutMs = src.IdleTimeoutMs
		p.RetryIntervalMs = src.RetryIntervalMs
		p.MaxPacketBytes = src.MaxPacketBytes
	}
	if p.Connections == 0 {
		p.Connections = vless.DefaultPluxConnections
	}
	if p.Connections < 2 {
		p.Connections = 2
	}
	if p.Connections > vless.MaxPluxConnections {
		p.Connections = vless.MaxPluxConnections
	}
	if p.DedupWindow == 0 {
		p.DedupWindow = vless.DefaultPluxDedupWindow
	}
	if p.DedupWindow < 8 {
		p.DedupWindow = 8
	}
	if p.DedupWindow > vless.MaxPluxDedupWindow {
		p.DedupWindow = vless.MaxPluxDedupWindow
	}
	if p.QueuePackets == 0 {
		p.QueuePackets = vless.DefaultPluxQueuePackets
	}
	if p.QueuePackets > vless.MaxPluxQueuePackets {
		p.QueuePackets = vless.MaxPluxQueuePackets
	}
	if p.IdleTimeoutMs == 0 {
		p.IdleTimeoutMs = vless.DefaultPluxIdleTimeoutMs
	}
	if p.IdleTimeoutMs < 100 {
		p.IdleTimeoutMs = 100
	}
	if p.IdleTimeoutMs > vless.MaxPluxIdleTimeoutMs {
		p.IdleTimeoutMs = vless.MaxPluxIdleTimeoutMs
	}
	if p.RetryIntervalMs == 0 {
		p.RetryIntervalMs = vless.DefaultPluxRetryIntervalMs
	}
	if p.RetryIntervalMs < 50 {
		p.RetryIntervalMs = 50
	}
	if p.RetryIntervalMs > vless.MaxPluxRetryIntervalMs {
		p.RetryIntervalMs = vless.MaxPluxRetryIntervalMs
	}
	if p.MaxPacketBytes == 0 {
		p.MaxPacketBytes = vless.DefaultPluxMaxPacketBytes
	}
	if p.MaxPacketBytes < 64 {
		p.MaxPacketBytes = 64
	}
	if p.MaxPacketBytes > vless.MaxPluxPacketBytes {
		p.MaxPacketBytes = vless.MaxPluxPacketBytes
	}
	return p
}

func newPluxClient(ctx context.Context, c *Client) *pluxClient {
	return &pluxClient{c: c, cfg: copyPluxConfig(c.config)}
}

type pluxGroup struct {
	pc       *pluxClient
	ctx      context.Context
	cancel   context.CancelFunc
	link     *buf.Link
	target   net.Destination
	globalID [8]byte
	groupID  [8]byte
	cfg      *vless.Plux

	seq          atomic.Uint64
	lastActivity atomic.Int64
	pending      atomic.Int64
	wg           sync.WaitGroup

	carriers []*pluxCarrier

	outMu sync.Mutex

	dedupMu sync.Mutex
	seen    map[uint64]struct{}
	order   []uint64

	errMu   sync.Mutex
	failErr error
}

func (g *pluxGroup) setError(err error) {
	if err == nil {
		return
	}
	g.errMu.Lock()
	if g.failErr == nil {
		g.failErr = err
	}
	g.errMu.Unlock()
}

func (g *pluxGroup) getError() error {
	g.errMu.Lock()
	defer g.errMu.Unlock()
	return g.failErr
}

func (g *pluxGroup) finish(err error) {
	g.setError(err)
	g.cancel()
}

func (g *pluxGroup) touch() {
	g.lastActivity.Store(time.Now().UnixNano())
}

func (c *pluxClient) Dispatch(ctx context.Context, link *buf.Link) (bool, error) {
	if c == nil || c.c == nil || c.c.open == nil || link == nil || link.Reader == nil || link.Writer == nil {
		return false, nil
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return false, nil
	}
	target := outbounds[len(outbounds)-1].Target
	if target.Network != net.Network_UDP {
		return false, nil
	}
	gctx, cancel := context.WithCancel(ctx)
	g := &pluxGroup{
		pc: c, ctx: gctx, cancel: cancel, link: link, target: target, cfg: c.cfg,
		seen: make(map[uint64]struct{}),
	}
	g.globalID = xudp.GetGlobalID(ctx)
	for {
		if _, err := rand.Read(g.groupID[:]); err != nil {
			cancel()
			return true, err
		}
		if g.groupID != ([8]byte{}) {
			break
		}
	}
	g.touch()
	conns := int(c.cfg.Connections)
	for i := 0; i < conns; i++ {
		carrier := &pluxCarrier{
			g:     g,
			queue: make(chan []byte, int(c.cfg.QueuePackets)),
		}
		g.carriers = append(g.carriers, carrier)
		g.wg.Add(1)
		go carrier.run(gctx)
	}
	g.wg.Add(1)
	go g.idleLoop()

	appDone := make(chan struct{})
	go func() {
		defer close(appDone)
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			if !mb.IsEmpty() {
				g.sendMultiBuffer(mb)
			} else {
				buf.ReleaseMulti(mb)
			}
			if err != nil {
				// Once the group has been finished (server close, idle stop or
				// teardown), interrupting the application reader produces a
				// synthetic pipe error that is not a group failure.
				if g.ctx.Err() == nil {
					if errors.Cause(err) != io.EOF {
						g.setError(err)
					} else {
						g.setError(nil)
					}
				}
				return
			}
		}
	}()

	select {
	case <-gctx.Done():
		cancel()
	case <-appDone:
		// Let carriers flush the datagrams already queued by the application
		// before tearing down their Mux links. UDP loss is still possible on a
		// broken carrier; this only avoids dropping locally queued frames on a
		// normal stream EOF.
		deadline := time.Now().Add(pluxFlushTimeout)
		for g.pending.Load() > 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}
	common.Interrupt(link.Reader)
	select {
	case <-appDone:
	case <-time.After(200 * time.Millisecond):
	}
	g.wg.Wait()
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	return true, g.getError()
}

// sendMultiBuffer copies every datagram out of the application buffer before
// releasing it and replicates the resulting immutable wire frame over all
// carriers.
func (g *pluxGroup) sendMultiBuffer(mb buf.MultiBuffer) {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		if b == nil || b.Len() == 0 {
			continue
		}
		if b.Len() > int32(g.cfg.MaxPacketBytes) {
			continue
		}
		target := g.target
		if b.UDP != nil && b.UDP.IsValid() {
			target = *b.UDP
			if target.Network == net.Network_Unknown {
				target.Network = net.Network_UDP
			}
		}
		if target.Network != net.Network_UDP {
			continue
		}
		payload := append([]byte(nil), b.Bytes()...)
		seq := g.seq.Add(1)
		frame, err := encodePluxFrame(SessionStatusPlux, target, g.globalID, g.groupID, seq, payload)
		if err != nil {
			continue
		}
		g.touch()
		for _, carrier := range g.carriers {
			carrier.enqueue(frame)
		}
	}
}

func (g *pluxGroup) idleLoop() {
	defer g.wg.Done()
	idle := time.Duration(g.cfg.IdleTimeoutMs) * time.Millisecond
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case <-g.ctx.Done():
			return
		case <-timer.C:
			last := g.lastActivity.Load()
			remaining := idle - time.Since(time.Unix(0, last))
			if remaining <= 0 {
				g.finish(nil)
				return
			}
			timer.Reset(remaining)
		}
	}
}

func (g *pluxGroup) onResponse(meta *FrameMetadata, payload []byte) {
	if meta == nil || meta.GlobalID != g.globalID || meta.GroupID != g.groupID {
		return
	}
	if meta.Target.Network != net.Network_UDP || !meta.Target.IsValid() {
		return
	}
	if meta.PluxSeq == 0 || !g.acceptSeq(meta.PluxSeq) {
		return
	}
	g.touch()
	b := buf.New()
	if len(payload) != 0 {
		_, _ = b.Write(payload)
	}
	dest := meta.Target
	b.UDP = &dest
	g.outMu.Lock()
	select {
	case <-g.ctx.Done():
		g.outMu.Unlock()
		b.Release()
		return
	default:
	}
	err := g.link.Writer.WriteMultiBuffer(buf.MultiBuffer{b})
	g.outMu.Unlock()
	if err != nil {
		g.finish(err)
	}
}

func (g *pluxGroup) acceptSeq(seq uint64) bool {
	g.dedupMu.Lock()
	defer g.dedupMu.Unlock()
	if _, ok := g.seen[seq]; ok {
		return false
	}
	g.seen[seq] = struct{}{}
	g.order = append(g.order, seq)
	window := int(g.cfg.DedupWindow)
	if len(g.order) > window {
		delete(g.seen, g.order[0])
		g.order = g.order[1:]
	}
	return true
}

type pluxCarrier struct {
	g     *pluxGroup
	queue chan []byte
}

func (c *pluxCarrier) enqueue(frame []byte) {
	g := c.g
	if g == nil || g.ctx.Err() != nil {
		return
	}
	g.pending.Add(1)
	select {
	case c.queue <- frame:
	default:
		g.pending.Add(-1)
	}
}

func (c *pluxCarrier) run(ctx context.Context) {
	defer c.g.wg.Done()
	defer c.drain()
	retry := time.Duration(c.g.cfg.RetryIntervalMs) * time.Millisecond
	if retry <= 0 {
		retry = time.Duration(vless.DefaultPluxRetryIntervalMs) * time.Millisecond
	}
	for {
		if ctx.Err() != nil {
			return
		}
		dctx, dcancel := context.WithCancel(ctx)
		linkCtx, link, err := c.g.pc.c.open(dctx)
		if err != nil || link == nil {
			if dcancel != nil {
				dcancel()
			}
			if link != nil {
				common.Interrupt(link.Reader)
				common.Interrupt(link.Writer)
			}
			c.drain()
			if !sleepPlux(ctx, retry) {
				return
			}
			continue
		}
		readerDone := make(chan error, 1)
		go func() {
			readerDone <- c.readLink(dctx, link)
		}()
		_ = linkCtx
		linkErr := c.writeLoop(ctx, link, readerDone)
		dcancel()
		common.Interrupt(link.Writer)
		common.Interrupt(link.Reader)
		// Drop queued frames from the dead carrier; the next carrier attempt
		// starts from a clean queue instead of replaying stale datagrams.
		c.drain()
		if linkErr != nil && ctx.Err() == nil {
			errors.LogDebug(ctx, "PLUX carrier reconnecting: ", linkErr)
		}
		if !sleepPlux(ctx, retry) {
			return
		}
	}
}

func (c *pluxCarrier) drain() {
	g := c.g
	for {
		select {
		case <-c.queue:
			if g != nil {
				g.pending.Add(-1)
			}
		default:
			return
		}
	}
}

func (c *pluxCarrier) writeLoop(ctx context.Context, link *buf.Link, readerDone <-chan error) error {
	keepalive, keepaliveErr := encodePluxKeepalive(c.g.target, c.g.globalID, c.g.groupID)
	if keepaliveErr != nil {
		return keepaliveErr
	}
	ticker := time.NewTicker(pluxKeepalivePeriod)
	defer ticker.Stop()
	writeFrame := func(frame []byte) error {
		b := buf.NewWithSize(int32(len(frame)) + 16)
		if _, err := b.Write(frame); err != nil {
			b.Release()
			return err
		}
		if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			return err
		}
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-readerDone:
			if err == nil {
				err = io.EOF
			}
			return err
		case <-ticker.C:
			if err := writeFrame(keepalive); err != nil {
				return err
			}
		case frame := <-c.queue:
			err := writeFrame(frame)
			c.g.pending.Add(-1)
			if err != nil {
				return err
			}
		}
	}
}

func (c *pluxCarrier) readLink(ctx context.Context, link *buf.Link) error {
	reader := &buf.BufferedReader{Reader: link.Reader}
	defer func() { buf.ReleaseMulti(reader.Buffer) }()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var meta FrameMetadata
		if err := meta.Unmarshal(reader, false); err != nil {
			return err
		}
		switch meta.SessionStatus {
		case SessionStatusPlux:
			if !meta.Option.Has(OptionData) {
				continue
			}
			size, err := serial.ReadUint16(reader)
			if err != nil {
				return err
			}
			if int(size) > int(c.g.cfg.MaxPacketBytes) {
				// The server's response limit is the protocol maximum, which
				// may be larger than this client's configured limit. Consume
				// the frame and drop it instead of breaking the carrier.
				if _, err := io.CopyN(io.Discard, reader, int64(size)); err != nil {
					return err
				}
				continue
			}
			var b *buf.Buffer
			if size == 0 {
				b = buf.New()
			} else {
				b = buf.NewWithSize(int32(size))
				if _, err := b.ReadFullFrom(reader, int32(size)); err != nil {
					b.Release()
					return err
				}
			}
			payload := append([]byte(nil), b.Bytes()...)
			b.Release()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.g.onResponse(&meta, payload)
		case SessionStatusPluxClose:
			c.g.finish(nil)
			return io.EOF
		case SessionStatusKeepAlive:
		default:
			return errors.New("unexpected PLUX carrier frame status: ", meta.SessionStatus)
		}
	}
}

func sleepPlux(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func encodePluxFrame(status SessionStatus, target net.Destination, globalID, groupID [8]byte, seq uint64, payload []byte) ([]byte, error) {
	if len(payload) > int(^uint16(0)) {
		return nil, errors.New("PLUX payload too large")
	}
	meta := FrameMetadata{
		SessionStatus: status,
		Option:        OptionData,
		Target:        target,
		GlobalID:      globalID,
		GroupID:       groupID,
		PluxSeq:       seq,
	}
	frame := buf.NewWithSize(int32(len(payload)) + 1024)
	if err := meta.WriteTo(frame); err != nil {
		frame.Release()
		return nil, err
	}
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(payload)))
	if _, err := frame.Write(length[:]); err != nil {
		frame.Release()
		return nil, err
	}
	if len(payload) != 0 {
		if _, err := frame.Write(payload); err != nil {
			frame.Release()
			return nil, err
		}
	}
	out := append([]byte(nil), frame.Bytes()...)
	frame.Release()
	return out, nil
}

func encodePluxKeepalive(target net.Destination, globalID, groupID [8]byte) ([]byte, error) {
	meta := FrameMetadata{
		SessionStatus: SessionStatusPlux,
		Target:        target,
		GlobalID:      globalID,
		GroupID:       groupID,
	}
	frame := buf.NewWithSize(256)
	if err := meta.WriteTo(frame); err != nil {
		frame.Release()
		return nil, err
	}
	out := append([]byte(nil), frame.Bytes()...)
	frame.Release()
	return out, nil
}

func encodePluxClose(target net.Destination, globalID, groupID [8]byte) ([]byte, error) {
	meta := FrameMetadata{
		SessionStatus: SessionStatusPluxClose,
		Target:        target,
		GlobalID:      globalID,
		GroupID:       groupID,
	}
	frame := buf.NewWithSize(256)
	if err := meta.WriteTo(frame); err != nil {
		frame.Release()
		return nil, err
	}
	out := append([]byte(nil), frame.Bytes()...)
	frame.Release()
	return out, nil
}

// ---- server-side PLUX ----------------------------------------------------

type pluxKey struct {
	user     [16]byte
	globalID [8]byte
	groupID  [8]byte
}

func pluxUserKey(ctx context.Context) ([16]byte, bool) {
	var key [16]byte
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil || inbound.User.Account == nil {
		return key, false
	}
	account, ok := inbound.User.Account.(*vless.MemoryAccount)
	if !ok || account.ID == nil {
		return key, false
	}
	id := account.ID.Bytes()
	if len(id) < len(key) {
		return key, false
	}
	copy(key[:], id[:len(key)])
	return key, true
}

var pluxGroupsRegistry = struct {
	sync.Mutex
	groups map[pluxKey]*pluxServerGroup
}{groups: make(map[pluxKey]*pluxServerGroup)}

type pluxServerGroup struct {
	key    pluxKey
	ctx    context.Context
	cancel context.CancelFunc
	target net.Destination
	flow   *inboundFlow
	seq    atomic.Uint64
	start  sync.Once

	mu           sync.Mutex
	members      map[*ServerWorker]*pluxMember
	idleTimer    *time.Timer
	emptyTimer   *time.Timer
	lastActivity time.Time
	draining     bool
	closed       bool
	drainCh      chan struct{}
	closeErr     error

	dedupMu sync.Mutex
	seen    map[uint64]struct{}
	order   []uint64
}

type pluxMember struct {
	g     *pluxServerGroup
	w     *ServerWorker
	queue chan []byte
	done  chan struct{}
}

type pluxOutput struct {
	g *pluxServerGroup
}

func getOrCreatePluxGroup(ctx context.Context, w *ServerWorker, meta *FrameMetadata) (*pluxServerGroup, error) {
	userKey, ok := pluxUserKey(ctx)
	if !ok {
		return nil, errors.New("PLUX requires an authenticated VLESS user")
	}
	key := pluxKey{user: userKey, globalID: meta.GlobalID, groupID: meta.GroupID}
	pluxGroupsRegistry.Lock()
	if g := pluxGroupsRegistry.groups[key]; g != nil {
		pluxGroupsRegistry.Unlock()
		return g, nil
	}
	gctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	g := &pluxServerGroup{
		key: key, ctx: gctx, cancel: cancel, target: meta.Target,
		members:      make(map[*ServerWorker]*pluxMember),
		lastActivity: time.Now(), drainCh: make(chan struct{}),
		seen: make(map[uint64]struct{}),
	}
	g.flow = newInboundFlow(gctx, key.globalID)
	g.flow.binding = nil
	g.idleTimer = time.AfterFunc(pluxServerIdlePeriod, g.expireIdle)
	pluxGroupsRegistry.groups[key] = g
	pluxGroupsRegistry.Unlock()
	return g, nil
}

// startDispatch starts the backend flow only after a carrier has joined the
// group, so responses cannot race ahead of the first member registration.
func (g *pluxServerGroup) startDispatch(w *ServerWorker) {
	g.start.Do(func() {
		go g.dispatch(w)
	})
}

func (g *pluxServerGroup) dispatch(w *ServerWorker) {
	out := &pluxOutput{g: g}
	if w == nil || w.dispatch == nil {
		g.closeWithError(errors.New("PLUX has no dispatcher"))
		return
	}
	err := w.dispatch(g.ctx, g.target, &buf.Link{Reader: g.flow, Writer: out})
	if err != nil {
		g.closeWithError(err)
		return
	}
	g.outputClosed(nil)
}

func (g *pluxServerGroup) touch() {
	g.mu.Lock()
	g.touchLocked()
	g.mu.Unlock()
}

func (g *pluxServerGroup) acceptSeq(seq uint64) bool {
	g.dedupMu.Lock()
	defer g.dedupMu.Unlock()
	if _, ok := g.seen[seq]; ok {
		return false
	}
	g.seen[seq] = struct{}{}
	g.order = append(g.order, seq)
	if len(g.order) > pluxServerDedupWindow {
		delete(g.seen, g.order[0])
		g.order = g.order[1:]
	}
	return true
}

func (g *pluxServerGroup) touchLocked() {
	if g.closed {
		return
	}
	g.lastActivity = time.Now()
	if g.idleTimer != nil {
		g.idleTimer.Reset(pluxServerIdlePeriod)
	}
}

func (g *pluxServerGroup) addMember(w *ServerWorker) (*pluxMember, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.draining {
		return nil, io.ErrClosedPipe
	}
	if m := g.members[w]; m != nil {
		g.touchLocked()
		return m, nil
	}
	if len(g.members) >= vless.MaxPluxConnections {
		return nil, errors.New("too many PLUX carriers in group")
	}
	m := &pluxMember{
		g: g, w: w,
		// The server queues responses for up to MaxPluxConnections carriers;
		// this queue is independent from the client's plux.queuePackets
		// setting, which bounds its local send queue.
		queue: make(chan []byte, pluxMemberQueueSize),
		done:  make(chan struct{}),
	}
	g.members[w] = m
	if g.emptyTimer != nil {
		g.emptyTimer.Stop()
		g.emptyTimer = nil
	}
	g.touchLocked()
	go m.run()
	return m, nil
}

func (g *pluxServerGroup) isClosedOrDraining() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed || g.draining
}

func (g *pluxServerGroup) removeMember(m *pluxMember) {
	g.mu.Lock()
	if g.members[m.w] == m {
		delete(g.members, m.w)
	}
	empty := len(g.members) == 0 && !g.closed
	draining := g.draining
	if empty && !draining && g.emptyTimer == nil {
		g.emptyTimer = time.AfterFunc(pluxEmptyGroupGrace, g.expireEmpty)
	}
	if !empty && g.emptyTimer != nil && !g.closed {
		g.emptyTimer.Stop()
		g.emptyTimer = nil
	}
	shouldClose := empty && draining
	g.mu.Unlock()
	if shouldClose {
		g.closeWithError(nil)
	}
}

func (g *pluxServerGroup) expireIdle() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	elapsed := time.Since(g.lastActivity)
	if elapsed < pluxServerIdlePeriod {
		g.idleTimer.Reset(pluxServerIdlePeriod - elapsed)
		g.mu.Unlock()
		return
	}
	// Close while holding the group lock so a carrier that is joining at the
	// same instant either becomes a member before the check or sees closed.
	flow, closed := g.closeLocked(nil)
	g.mu.Unlock()
	if closed {
		g.completeClose(flow)
	}
}

func (g *pluxServerGroup) expireEmpty() {
	g.mu.Lock()
	g.emptyTimer = nil
	if len(g.members) != 0 || g.closed || g.draining {
		g.mu.Unlock()
		return
	}
	flow, closed := g.closeLocked(nil)
	g.mu.Unlock()
	if closed {
		g.completeClose(flow)
	}
}

// closeLocked marks the group closed and returns the backend flow. The caller
// must hold g.mu and call completeClose after unlocking.
func (g *pluxServerGroup) closeLocked(err error) (*inboundFlow, bool) {
	if g.closed {
		return nil, false
	}
	g.closed = true
	if g.closeErr == nil {
		g.closeErr = err
	}
	if g.idleTimer != nil {
		g.idleTimer.Stop()
	}
	if g.emptyTimer != nil {
		g.emptyTimer.Stop()
		g.emptyTimer = nil
	}
	if !g.draining {
		g.draining = true
		close(g.drainCh)
	}
	return g.flow, true
}

func (g *pluxServerGroup) completeClose(flow *inboundFlow) {
	pluxGroupsRegistry.Lock()
	if pluxGroupsRegistry.groups[g.key] == g {
		delete(pluxGroupsRegistry.groups, g.key)
	}
	pluxGroupsRegistry.Unlock()
	g.cancel()
	if flow != nil {
		flow.Interrupt()
		flow.finish(true)
	}
}

func (g *pluxServerGroup) closeWithError(err error) {
	g.mu.Lock()
	flow, closed := g.closeLocked(err)
	g.mu.Unlock()
	if closed {
		g.completeClose(flow)
	}
}

func (g *pluxServerGroup) outputClosed(err error) {
	if err != nil {
		g.closeWithError(err)
		return
	}
	var shouldClose bool
	g.mu.Lock()
	if !g.closed {
		if !g.draining {
			g.draining = true
			close(g.drainCh)
		}
		shouldClose = len(g.members) == 0
	}
	g.mu.Unlock()
	if shouldClose {
		g.closeWithError(nil)
	}
}

func (g *pluxServerGroup) broadcast(frame []byte) {
	g.mu.Lock()
	if g.closed || g.draining {
		g.mu.Unlock()
		return
	}
	g.touchLocked()
	members := make([]*pluxMember, 0, len(g.members))
	for _, m := range g.members {
		members = append(members, m)
	}
	g.mu.Unlock()
	for _, m := range members {
		select {
		case m.queue <- frame:
		default:
		}
	}
}

func (m *pluxMember) run() {
	defer close(m.done)
	defer m.g.removeMember(m)
	for {
		select {
		case <-m.g.drainCh:
			m.drainAndClose()
			return
		default:
		}
		select {
		case <-m.w.WaitClosed():
			return
		case <-m.g.drainCh:
			m.drainAndClose()
			return
		case frame := <-m.queue:
			if err := m.write(frame); err != nil {
				return
			}
		}
	}
}

// drainAndClose flushes queued responses before telling the client that the
// server-side group is finished. The close frame is best-effort like any
// other carrier write.
func (m *pluxMember) drainAndClose() {
	for {
		select {
		case frame := <-m.queue:
			if err := m.write(frame); err != nil {
				return
			}
		default:
			frame, err := encodePluxClose(m.g.target, m.g.key.globalID, m.g.key.groupID)
			if err == nil {
				_ = m.write(frame)
			}
			return
		}
	}
}

func (m *pluxMember) write(frame []byte) error {
	b := buf.NewWithSize(int32(len(frame)) + 16)
	if _, err := b.Write(frame); err != nil {
		b.Release()
		return err
	}
	m.w.writeMutex.Lock()
	return m.w.writeAndUnlock(buf.MultiBuffer{b}, nil)
}

func (o *pluxOutput) WriteMultiBuffer(data buf.MultiBuffer) error {
	defer buf.ReleaseMulti(data)
	g := o.g
	if g == nil {
		return io.ErrClosedPipe
	}
	if g.isClosedOrDraining() {
		return io.ErrClosedPipe
	}
	for _, b := range data {
		if b == nil || b.Len() == 0 {
			continue
		}
		if b.Len() > int32(vless.MaxPluxPacketBytes) {
			continue
		}
		target := g.target
		if b.UDP != nil && b.UDP.IsValid() {
			dest := *b.UDP
			if dest.Network == net.Network_Unknown {
				dest.Network = net.Network_UDP
			}
			if dest.Network == net.Network_UDP {
				target = dest
			}
		}
		if target.Network != net.Network_UDP || !target.IsValid() {
			continue
		}
		payload := append([]byte(nil), b.Bytes()...)
		seq := g.seq.Add(1)
		frame, err := encodePluxFrame(SessionStatusPlux, target, g.key.globalID, g.key.groupID, seq, payload)
		if err != nil {
			continue
		}
		g.broadcast(frame)
	}
	return nil
}

func (o *pluxOutput) Close() error {
	if o != nil && o.g != nil {
		o.g.outputClosed(nil)
	}
	return nil
}

func (o *pluxOutput) Interrupt() {
	if o != nil && o.g != nil {
		o.g.outputClosed(io.ErrClosedPipe)
	}
}

func (x *inboundFlow) acceptPlux(data buf.MultiBuffer) error {
	x.access.Lock()
	if !x.uplinkBound {
		x.uplinkPending += int64(data.Len())
	} else if counter := x.uplinkCounter; counter != nil {
		x.access.Unlock()
		counter.Add(int64(data.Len()))
		x.access.Lock()
	}
	defer x.access.Unlock()
	if x.requestErr != nil {
		buf.ReleaseMulti(data)
		return x.requestErr
	}
	if x.limit >= 0 && len(x.request) > 0 && x.request.Len() > x.limit {
		// UDP is droppable. Never hold the flow lock waiting for a slow
		// backend while a concurrent Interrupt/close needs the same lock.
		buf.ReleaseMulti(data)
		return nil
	}
	if len(x.request) == 0 {
		x.request = data
	} else {
		x.request, _ = buf.MergeMulti(x.request, data)
	}
	x.requestWake.Broadcast()
	return nil
}

func (w *ServerWorker) touchPluxCarrier() {
	w.Lock()
	if !w.Closed() && w.timer != nil {
		w.timer.Reset(pluxServerIdlePeriod)
	}
	w.Unlock()
}

func (w *ServerWorker) handlePluxFrame(ctx context.Context, meta *FrameMetadata, reader *buf.BufferedReader) error {
	if !w.switchEnabled {
		return errors.New("PLUX frame on non-switch flow")
	}
	if meta == nil || meta.Target.Network != net.Network_UDP || !meta.Target.IsValid() {
		return errors.New("invalid PLUX target")
	}
	if meta.GroupID == ([8]byte{}) {
		return errors.New("PLUX frame without group id")
	}
	if meta.SessionStatus == SessionStatusPluxClose {
		w.touchPluxCarrier()
		if userKey, ok := pluxUserKey(ctx); ok {
			key := pluxKey{user: userKey, globalID: meta.GlobalID, groupID: meta.GroupID}
			pluxGroupsRegistry.Lock()
			g := pluxGroupsRegistry.groups[key]
			pluxGroupsRegistry.Unlock()
			if g != nil {
				g.closeWithError(nil)
			}
		}
		return nil
	}
	if !meta.Option.Has(OptionData) {
		// Data-less PLUX frames are carrier keepalives: refresh the physical
		// carrier and any existing group without creating a backend flow.
		w.touchPluxCarrier()
		if userKey, ok := pluxUserKey(ctx); ok {
			key := pluxKey{user: userKey, globalID: meta.GlobalID, groupID: meta.GroupID}
			pluxGroupsRegistry.Lock()
			g := pluxGroupsRegistry.groups[key]
			pluxGroupsRegistry.Unlock()
			if g != nil {
				g.touch()
			}
		}
		return nil
	}
	size, err := serial.ReadUint16(reader)
	if err != nil {
		return err
	}
	if int(size) > int(vless.MaxPluxPacketBytes) {
		return errors.New("PLUX request packet too large: ", size)
	}
	var b *buf.Buffer
	if size == 0 {
		b = buf.New()
	} else {
		b = buf.NewWithSize(int32(size))
		if _, err := b.ReadFullFrom(reader, int32(size)); err != nil {
			b.Release()
			return err
		}
	}
	if meta.PluxSeq == 0 {
		b.Release()
		return errors.New("PLUX data frame without sequence number")
	}
	dest := meta.Target
	b.UDP = &dest
	w.touchPluxCarrier()
	g, err := getOrCreatePluxGroup(ctx, w, meta)
	if err != nil {
		b.Release()
		return err
	}
	if g.isClosedOrDraining() {
		b.Release()
		return nil
	}
	if _, err := g.addMember(w); err != nil {
		b.Release()
		if errors.Cause(err) == io.ErrClosedPipe {
			return nil
		}
		return err
	}
	g.startDispatch(w)
	if !g.acceptSeq(meta.PluxSeq) {
		b.Release()
		g.touch()
		return nil
	}
	if err := g.flow.acceptPlux(buf.MultiBuffer{b}); err != nil {
		g.closeWithError(err)
		return nil
	}
	g.touch()
	return nil
}
