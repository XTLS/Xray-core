package multiplex

import (
	"context"
	"crypto/rand"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
)

// NewSwitchClient creates the client used by flow xtls-rprx-switch. TCP
// streams start on Mux and migrate to dedicated VLESS connections after the
// configured trigger; UDP streams use PLUX when enabled.
func NewSwitchClient(ctx context.Context, config *vless.Multiplex, network string, open func(context.Context) (context.Context, *buf.Link, error), openSwitch func(context.Context, []byte, net.Destination) (context.Context, *buf.Link, error)) *Client {
	if config == nil {
		config = &vless.Multiplex{}
	}
	return newClient(ctx, config, network, open, openSwitch, true)
}

type switchTokenKey struct{}

// ContextWithSwitchToken attaches a one-time server token to a dedicated
// switch-request connection.
func ContextWithSwitchToken(ctx context.Context, token []byte) context.Context {
	c := append([]byte(nil), token...)
	return context.WithValue(ctx, switchTokenKey{}, c)
}

// SwitchTokenFromContext returns the token attached for RequestCommandSwitch.
func SwitchTokenFromContext(ctx context.Context) []byte {
	token, _ := ctx.Value(switchTokenKey{}).([]byte)
	return append([]byte(nil), token...)
}

const (
	switchStateIdle = iota
	switchStateSwitched
	switchStateDisabled
	switchStateFatal
)

type clientSwitch struct {
	c       *Client
	carrier *carrier
	s       *Session
	ctx     context.Context
	cfg     *vless.Switch

	mu        sync.Mutex
	state     int
	bytes     int64
	token     [8]byte
	dedicated *buf.Link
	dedCtx    context.Context

	ackCh      chan [8]byte
	readyCh    chan struct{}
	cancelCh   chan struct{}
	readyOnce  sync.Once
	cancelOnce sync.Once

	closed    atomic.Bool
	closedCh  chan struct{}
	closeOnce sync.Once
	timer     atomic.Pointer[time.Timer]
}

func (c *Client) startClientSwitch(ctx context.Context, s *Session) {
	if c == nil || !c.switchMode || c.openSwitch == nil || c.config == nil || !c.config.SwitchEnabled() {
		return
	}
	cfg := c.config.Switch
	if cfg == nil {
		cfg = &vless.Switch{}
	}
	sw := &clientSwitch{
		c: c, carrier: s.parent, s: s, ctx: ctx, cfg: cfg,
		ackCh: make(chan [8]byte, 1), readyCh: make(chan struct{}),
		cancelCh: make(chan struct{}), closedCh: make(chan struct{}),
	}
	if delay := cfg.GetAfterDelayMs(); delay > 0 {
		sw.timer.Store(time.AfterFunc(time.Duration(delay)*time.Millisecond, sw.tryTimer))
	}
	s.sw = sw
}

func (sw *clientSwitch) markClosed() {
	sw.closed.Store(true)
	sw.closeOnce.Do(func() { close(sw.closedCh) })
	if timer := sw.timer.Load(); timer != nil {
		timer.Stop()
	}
}

func (sw *clientSwitch) onControl(meta *FrameMetadata) {
	switch meta.SessionStatus {
	case SessionStatusSwitchAck:
		select {
		case sw.ackCh <- meta.Token:
		default:
		}
	case SessionStatusSwitchReady:
		sw.readyOnce.Do(func() { close(sw.readyCh) })
	case SessionStatusSwitchCancel:
		sw.cancelOnce.Do(func() { close(sw.cancelCh) })
	}
}

func (s *Session) onSwitchControl(meta *FrameMetadata) {
	if s.sw != nil {
		s.sw.onControl(meta)
	}
}

func (sw *clientSwitch) setFallback() {
	if sw.cfg.Fallback {
		sw.state = switchStateDisabled
	} else {
		sw.state = switchStateFatal
	}
}

// write serializes all application writes with the switch handshake. This
// guarantees no old-Mux data can race a switch marker.
func (sw *clientSwitch) write(raw buf.MultiBuffer, mux func(buf.MultiBuffer) error) error {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.closed.Load() {
		buf.ReleaseMulti(raw)
		return io.ErrClosedPipe
	}
	switch sw.state {
	case switchStateFatal:
		buf.ReleaseMulti(raw)
		return io.ErrClosedPipe
	case switchStateSwitched:
		return sw.writeDedicatedLocked(raw)
	case switchStateDisabled:
		return mux(raw)
	case switchStateIdle:
		sw.bytes += int64(raw.Len())
		if afterBytes := sw.cfg.GetAfterBytes(); afterBytes > 0 && sw.bytes >= int64(afterBytes) {
			// The server only knows this logical session after its New frame.
			// Announce an empty session first when the byte trigger fires
			// before any data has been written to the Mux carrier.
			if sw.s.first {
				if err := mux(nil); err != nil {
					buf.ReleaseMulti(raw)
					return err
				}
			}
			sw.attemptLocked()
			switch sw.state {
			case switchStateSwitched:
				return sw.writeDedicatedLocked(raw)
			case switchStateFatal:
				buf.ReleaseMulti(raw)
				return io.ErrClosedPipe
			default:
				return mux(raw)
			}
		}
		return mux(raw)
	default:
		return mux(raw)
	}
}

func (sw *clientSwitch) writeDedicatedLocked(raw buf.MultiBuffer) error {
	if sw.dedicated == nil {
		buf.ReleaseMulti(raw)
		return io.ErrClosedPipe
	}
	err := sw.dedicated.Writer.WriteMultiBuffer(raw)
	if err != nil {
		sw.state = switchStateFatal
		sw.markClosed()
	}
	return err
}

func (sw *clientSwitch) tryTimer() {
	if sw.closed.Load() {
		return
	}
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.state != switchStateIdle || sw.closed.Load() {
		return
	}
	// The timer can fire before the application writes anything. Announce
	// the logical session on the Mux carrier first, otherwise the server has
	// no session to switch and would cancel the request.
	if sw.s.first {
		if err := sw.s.writeMux(nil); err != nil {
			sw.setFallback()
			return
		}
	}
	sw.attemptLocked()
}

func (sw *clientSwitch) timeout() time.Duration {
	ms := sw.cfg.GetTimeoutMs()
	if ms < 100 {
		ms = vless.DefaultSwitchTimeoutMs
	}
	return time.Duration(ms) * time.Millisecond
}

func (sw *clientSwitch) pendingLimit() uint32 {
	limit := sw.cfg.GetMaxPendingBytes()
	if limit == 0 {
		limit = vless.DefaultSwitchMaxPending
	}
	if limit > vless.MaxSwitchPendingBytes {
		limit = vless.MaxSwitchPendingBytes
	}
	return limit
}

// attemptLocked performs one switch attempt. sw.mu must be held.
func (sw *clientSwitch) attemptLocked() {
	if sw.state != switchStateIdle {
		return
	}
	c, car, s := sw.c, sw.carrier, sw.s
	if sw.closed.Load() || car == nil || c.tcp == nil || c.openSwitch == nil {
		sw.setFallback()
		return
	}
	// Send the switch request on the old carrier. All earlier Mux writes are
	// complete because sw.mu serializes writes and writeMutex orders frames.
	frame := buf.NewWithSize(1024)
	meta := FrameMetadata{SessionID: s.ID, SessionStatus: SessionStatusSwitchRequest, PendingLimit: sw.pendingLimit()}
	if err := meta.WriteTo(frame); err != nil {
		frame.Release()
		sw.setFallback()
		return
	}
	car.writeMutex.Lock()
	err := car.writeAndUnlock(buf.MultiBuffer{frame}, nil)
	if err != nil {
		sw.setFallback()
		return
	}

	timeout := sw.timeout()
	timer := time.NewTimer(timeout)
	var token [8]byte
	select {
	case token = <-sw.ackCh:
		timer.Stop()
	case <-sw.cancelCh:
		timer.Stop()
		sw.setFallback()
		return
	case <-car.WaitClosed():
		timer.Stop()
		sw.setFallback()
		return
	case <-sw.closedCh:
		timer.Stop()
		sw.setFallback()
		return
	case <-sw.ctx.Done():
		timer.Stop()
		sw.setFallback()
		return
	case <-timer.C:
		sw.setFallback()
		return
	}
	if token == ([8]byte{}) {
		sw.setFallback()
		return
	}

	dctx, dlink, err := c.openSwitch(sw.ctx, token[:], s.target)
	if err != nil || dlink == nil {
		if dlink != nil {
			common.Interrupt(dlink.Reader)
			common.Interrupt(dlink.Writer)
		}
		sw.setFallback()
		return
	}
	sw.token = token
	sw.dedCtx = dctx
	sw.dedicated = dlink

	// Wait for the old carrier's SwitchReady barrier. Until this arrives, old
	// Mux response frames may still be written to the application output.
	readyTimer := time.NewTimer(timeout)
	select {
	case <-sw.readyCh:
		readyTimer.Stop()
	case <-sw.cancelCh:
		readyTimer.Stop()
		sw.abandonDedicatedLocked()
		sw.setFallback()
		return
	case <-sw.closedCh:
		readyTimer.Stop()
		sw.abandonDedicatedLocked()
		sw.state = switchStateFatal
		return
	case <-car.WaitClosed():
		readyTimer.Stop()
		sw.abandonDedicatedLocked()
		sw.setFallback()
		return
	case <-sw.ctx.Done():
		readyTimer.Stop()
		sw.abandonDedicatedLocked()
		sw.state = switchStateFatal
		return
	case <-readyTimer.C:
		// The server may already have accepted the dedicated connection.
		// Falling back to Mux now could race that binding, so fail closed.
		sw.abandonDedicatedLocked()
		sw.state = switchStateFatal
		return
	}

	// Detach this logical session from the old carrier. The client Session
	// keeps its done channel and output ownership; only old-carrier framing
	// stops here.
	car.Lock()
	if car.sessions[s.ID] == s {
		delete(car.sessions, s.ID)
		delete(car.ready, s.ID)
		if s.phase == outputOpen {
			car.active--
		}
		// phase stays open so local Close still seals the application.
	}
	car.Unlock()
	if sw.closed.Load() {
		sw.abandonDedicatedLocked()
		sw.state = switchStateFatal
		return
	}
	sw.state = switchStateSwitched
	go sw.pumpDedicated(sw.ctx, sw.dedicated)
	go func(link *buf.Link, closedCh <-chan struct{}, ctx context.Context) {
		select {
		case <-closedCh:
		case <-ctx.Done():
		}
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
	}(sw.dedicated, sw.closedCh, sw.ctx)
}

func (sw *clientSwitch) abandonDedicatedLocked() {
	link := sw.dedicated
	sw.dedicated = nil
	if link != nil {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
	}
}

// pumpDedicated reads the dedicated response stream and publishes it to the
// application after the switch barrier has passed.
func (sw *clientSwitch) pumpDedicated(ctx context.Context, link *buf.Link) {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if !mb.IsEmpty() {
			werr := sw.s.output.WriteMultiBuffer(mb)
			if werr != nil {
				sw.s.CloseWithError(werr)
				return
			}
		} else {
			buf.ReleaseMulti(mb)
		}
		if err != nil {
			if errors.Cause(err) == io.EOF {
				sw.s.CloseWithError(nil)
			} else {
				sw.s.CloseWithError(err)
			}
			return
		}
		if ctx.Err() != nil {
			sw.s.CloseWithError(ctx.Err())
			return
		}
	}
}

// ---- server-side Switch ----------------------------------------------------

const (
	// Match the largest configurable switch.timeoutMs so a slow dedicated
	// connection dial cannot be rejected after the client was told to wait.
	switchPendingTTL      = 60 * time.Second
	maxSwitchPendingCount = 4096
)

type switchPending struct {
	w       *ServerWorker
	session *Session
	user    [16]byte
	limit   uint32
	expires time.Time
	timer   *time.Timer
}

var switchPendingRegistry = struct {
	sync.Mutex
	m         map[[8]byte]*switchPending
	bySession map[*Session][8]byte
}{
	m:         make(map[[8]byte]*switchPending),
	bySession: make(map[*Session][8]byte),
}

func registerSwitchPending(token [8]byte, p *switchPending) (ok bool, full bool) {
	switchPendingRegistry.Lock()
	defer switchPendingRegistry.Unlock()
	if _, exists := switchPendingRegistry.m[token]; exists {
		return false, false
	}
	if len(switchPendingRegistry.m) >= maxSwitchPendingCount {
		return false, true
	}
	if oldToken, exists := switchPendingRegistry.bySession[p.session]; exists {
		if old := switchPendingRegistry.m[oldToken]; old != nil {
			delete(switchPendingRegistry.m, oldToken)
			if old.timer != nil {
				old.timer.Stop()
			}
		}
	}
	switchPendingRegistry.m[token] = p
	switchPendingRegistry.bySession[p.session] = token
	return true, false
}

func removeSwitchPending(token [8]byte, p *switchPending) {
	switchPendingRegistry.Lock()
	removed := false
	if switchPendingRegistry.m[token] == p {
		delete(switchPendingRegistry.m, token)
		if switchPendingRegistry.bySession[p.session] == token {
			delete(switchPendingRegistry.bySession, p.session)
		}
		removed = true
	}
	switchPendingRegistry.Unlock()
	if removed && p.timer != nil {
		p.timer.Stop()
	}
}

func popSwitchPending(token []byte, user [16]byte) *switchPending {
	if len(token) != 8 {
		return nil
	}
	var k [8]byte
	copy(k[:], token)
	switchPendingRegistry.Lock()
	p := switchPendingRegistry.m[k]
	if p == nil || p.user != user {
		switchPendingRegistry.Unlock()
		return nil
	}
	delete(switchPendingRegistry.m, k)
	if switchPendingRegistry.bySession[p.session] == k {
		delete(switchPendingRegistry.bySession, p.session)
	}
	switchPendingRegistry.Unlock()
	if p.timer != nil {
		p.timer.Stop()
	}
	if time.Now().After(p.expires) {
		return nil
	}
	return p
}

func (w *ServerWorker) sendSwitchControl(sessionID uint16, status SessionStatus, token [8]byte) error {
	frame := buf.NewWithSize(1024)
	meta := FrameMetadata{SessionID: sessionID, SessionStatus: status, Token: token}
	if err := meta.WriteTo(frame); err != nil {
		frame.Release()
		return err
	}
	w.writeMutex.Lock()
	return w.writeAndUnlock(buf.MultiBuffer{frame}, nil)
}

func (w *ServerWorker) handleSwitchRequest(ctx context.Context, meta *FrameMetadata) error {
	if !w.switchEnabled {
		_ = w.sendSwitchControl(meta.SessionID, SessionStatusSwitchCancel, [8]byte{})
		// Keep the Mux carrier and its logical session alive so a client with
		// fallback enabled can continue on the original connection.
		return nil
	}
	w.RLock()
	s := w.sessions[meta.SessionID]
	live := s != nil && s.phase == outputOpen && s.flow != nil && s.target.Network == net.Network_TCP && s.flow.GlobalID == ([8]byte{})
	w.RUnlock()
	if !live {
		_ = w.sendSwitchControl(meta.SessionID, SessionStatusSwitchCancel, [8]byte{})
		return nil
	}
	user, ok := pluxUserKey(ctx)
	if !ok {
		_ = w.sendSwitchControl(meta.SessionID, SessionStatusSwitchCancel, [8]byte{})
		return errors.New("switch request without authenticated user")
	}
	limit := meta.PendingLimit
	if limit == 0 {
		limit = vless.DefaultSwitchMaxPending
	}
	if limit > vless.MaxSwitchPendingBytes {
		_ = w.sendSwitchControl(meta.SessionID, SessionStatusSwitchCancel, [8]byte{})
		return errors.New("switch pending limit exceeds maximum")
	}

	var token [8]byte
	var pending *switchPending
	for attempt := 0; ; attempt++ {
		if attempt >= 32 {
			_ = w.sendSwitchControl(meta.SessionID, SessionStatusSwitchCancel, [8]byte{})
			return errors.New("cannot allocate switch token")
		}
		if _, err := rand.Read(token[:]); err != nil {
			_ = w.sendSwitchControl(meta.SessionID, SessionStatusSwitchCancel, [8]byte{})
			return err
		}
		allZero := true
		for _, b := range token {
			if b != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			continue
		}
		tok := token
		pending = &switchPending{
			w: w, session: s, user: user, limit: limit,
			expires: time.Now().Add(switchPendingTTL),
		}
		req := pending
		req.timer = time.AfterFunc(switchPendingTTL, func() {
			removeSwitchPending(tok, req)
		})
		ok, full := registerSwitchPending(token, pending)
		if ok {
			break
		}
		req.timer.Stop()
		if full {
			_ = w.sendSwitchControl(meta.SessionID, SessionStatusSwitchCancel, [8]byte{})
			return errors.New("too many pending switch requests")
		}
	}
	if err := w.sendSwitchControl(meta.SessionID, SessionStatusSwitchAck, token); err != nil {
		removeSwitchPending(token, pending)
		return err
	}
	errors.LogDebug(ctx, "queued switch request for session ", meta.SessionID)
	return nil
}

// switchSink is the ordered response queue for a migrated TCP stream.
type switchSink struct {
	writer buf.Writer
	link   *buf.Link
	limit  int32

	mu       sync.Mutex
	wake     *sync.Cond
	queue    buf.MultiBuffer
	queued   int32
	finished bool
	aborted  bool
	failErr  error
	done     chan struct{}
	started  bool
}

func newSwitchSink(link *buf.Link, limit int32) *switchSink {
	if limit < 0 {
		limit = -1
	}
	s := &switchSink{writer: link.Writer, link: link, limit: limit, done: make(chan struct{})}
	s.wake = sync.NewCond(&s.mu)
	return s
}

func (s *switchSink) start() {
	s.mu.Lock()
	if !s.started && !s.aborted {
		s.started = true
		go s.loop()
	}
	s.mu.Unlock()
}

func (s *switchSink) loop() {
	defer close(s.done)
	for {
		s.mu.Lock()
		for len(s.queue) == 0 && !s.finished && !s.aborted {
			s.wake.Wait()
		}
		if s.aborted {
			s.queue = buf.ReleaseMulti(s.queue)
			s.queued = 0
			s.wake.Broadcast()
			s.mu.Unlock()
			return
		}
		if len(s.queue) == 0 {
			s.mu.Unlock()
			return
		}
		data := s.queue
		s.queue = nil
		s.queued = 0
		s.wake.Broadcast()
		s.mu.Unlock()
		if err := s.writer.WriteMultiBuffer(data); err != nil {
			s.abort(err)
			return
		}
	}
}

// enqueue transfers ownership of data to the sink. It waits while the queue is
// above the configured flow limit.
func (s *switchSink) enqueue(data buf.MultiBuffer, limit int32) error {
	n := data.Len()
	if s.limit >= 0 && (limit < 0 || s.limit < limit) {
		limit = s.limit
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if s.aborted {
			buf.ReleaseMulti(data)
			if s.failErr != nil {
				return s.failErr
			}
			return io.ErrClosedPipe
		}
		if s.finished {
			buf.ReleaseMulti(data)
			return io.ErrClosedPipe
		}
		if limit < 0 || s.queued <= limit {
			if len(s.queue) == 0 {
				s.queue = data
			} else {
				s.queue, _ = buf.MergeMulti(s.queue, data)
			}
			s.queued += n
			s.wake.Signal()
			return nil
		}
		s.wake.Wait()
	}
}

func (s *switchSink) finish() {
	s.mu.Lock()
	if !s.aborted && !s.finished {
		s.finished = true
		s.wake.Broadcast()
	}
	s.mu.Unlock()
}

func (s *switchSink) abort(err error) {
	s.mu.Lock()
	if !s.aborted {
		s.aborted = true
		if err == nil {
			err = io.ErrClosedPipe
		}
		s.failErr = err
		s.queue = buf.ReleaseMulti(s.queue)
		s.queued = 0
		s.wake.Broadcast()
	}
	s.mu.Unlock()
}

func (s *switchSink) err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failErr
}

// activateSwitch detaches the old session from the Mux carrier and installs the
// dedicated response sink while holding flow ownership so responses stay
// ordered across the migration.
func (w *ServerWorker) activateSwitch(s *Session, sink *switchSink) error {
	x := s.flow
	if x == nil {
		return errors.New("switch without inbound flow")
	}
	// Wait for any old-Mux response write in progress. New writes take the
	// producer lock too and observe the switch sink once it is installed.
	s.producer.Lock()
	defer s.producer.Unlock()
	x.access.Lock()
	defer x.access.Unlock()
	w.Lock()
	if w.Closed() || s.phase != outputOpen || w.sessions[s.ID] != s || x.binding != s || x.GlobalID != ([8]byte{}) || x.switched || x.requestErr != nil || x.responseErr != nil || s.target.Network != net.Network_TCP {
		w.Unlock()
		return errors.New("switch session is no longer live")
	}
	delete(w.sessions, s.ID)
	delete(w.ready, s.ID)
	if s.phase == outputOpen {
		w.active--
	}
	s.phase = outputDone
	if s.done != nil {
		close(s.done)
	}
	w.Unlock()

	x.binding = nil
	x.switched = true
	x.switchSink = sink
	pending := x.response
	x.response = nil
	x.responseWake.Broadcast()
	if len(pending) != 0 {
		// Queue under flow ownership before any backend write can observe the
		// sink, preserving response order at the migration boundary.
		_ = sink.enqueue(pending, -1)
	}
	return nil
}

// AcceptSwitch handles a dedicated RequestCommandSwitch connection and binds
// it to the pending flow that requested the switch.
func AcceptSwitch(ctx context.Context, dispatch func(context.Context, net.Destination, *buf.Link) error, link *buf.Link, addons *encoding.Addons) error {
	if addons == nil {
		return errors.New("missing switch addons")
	}
	user, ok := pluxUserKey(ctx)
	if !ok {
		return errors.New("switch connection without authenticated user")
	}
	p := popSwitchPending(addons.Seed, user)
	if p == nil {
		return errors.New("invalid or expired switch token")
	}
	s, w := p.session, p.w
	if s == nil || w == nil || s.flow == nil {
		return errors.New("invalid switch pending state")
	}
	limit := int32(p.limit)
	if limit <= 0 {
		limit = int32(vless.DefaultSwitchMaxPending)
	}
	sink := newSwitchSink(link, limit)
	sink.start()
	if err := w.activateSwitch(s, sink); err != nil {
		sink.abort(err)
		_ = w.sendSwitchControl(s.ID, SessionStatusSwitchCancel, [8]byte{})
		return err
	}
	// The barrier tells the client that old-Mux response turns are complete
	// and that it may start reading the dedicated response stream.
	if err := w.sendSwitchControl(s.ID, SessionStatusSwitchReady, [8]byte{}); err != nil {
		sink.abort(err)
		s.flow.abortSwitch(sink, err)
		return err
	}
	errors.LogInfo(ctx, "switched session ", s.ID, " to dedicated connection")

	uplinkDone := make(chan error, 1)
	go func() {
		var err error
		for {
			mb, rerr := link.Reader.ReadMultiBuffer()
			if !mb.IsEmpty() {
				if aerr := s.flow.acceptSwitch(mb, sink); aerr != nil {
					buf.ReleaseMulti(mb)
					err = aerr
					break
				}
			} else {
				buf.ReleaseMulti(mb)
			}
			if rerr != nil {
				err = rerr
				break
			}
		}
		uplinkDone <- err
	}()

	for {
		select {
		case <-sink.done:
			err := sink.err()
			s.flow.abortSwitch(sink, err)
			return err
		case <-ctx.Done():
			s.flow.abortSwitch(sink, ctx.Err())
			return ctx.Err()
		case err := <-uplinkDone:
			uplinkDone = nil
			if err == nil {
				err = io.EOF
			}
			if err == io.EOF {
				// Half-close: the client finished sending, but responses may
				// still drain from the backend.
				s.flow.endSwitchRequest(sink)
				continue
			}
			s.flow.abortSwitch(sink, err)
			return err
		}
	}
}

func (x *inboundFlow) endSwitchRequest(sink *switchSink) {
	x.access.Lock()
	if x.switchSink == sink && x.requestErr == nil {
		x.requestErr = io.EOF
		x.requestWake.Broadcast()
	}
	x.access.Unlock()
}

func (x *inboundFlow) acceptSwitch(data buf.MultiBuffer, sink *switchSink) error {
	x.access.Lock()
	if !x.uplinkBound {
		x.uplinkPending += int64(data.Len())
	} else if counter := x.uplinkCounter; counter != nil {
		counter.Add(int64(data.Len()))
	}
	defer x.access.Unlock()
	for {
		if x.switchSink != sink || x.requestErr != nil {
			return io.ErrClosedPipe
		}
		if x.limit < 0 || x.request.Len() <= x.limit {
			if len(x.request) == 0 {
				x.request = data
			} else {
				x.request, _ = buf.MergeMulti(x.request, data)
			}
			x.requestWake.Broadcast()
			return nil
		}
		x.requestWake.Wait()
	}
}

func (x *inboundFlow) abortSwitch(sink *switchSink, err error) {
	if sink != nil {
		// Wake producers and flowOutput waiters before taking x.access.
		sink.abort(err)
	}
	x.access.Lock()
	if x.switchSink == sink {
		x.switchSink = nil
	}
	if x.requestErr == nil {
		if err == nil || err == io.EOF {
			x.requestErr = io.EOF
		} else {
			x.requestErr = err
		}
	}
	if x.responseErr == nil {
		if err == nil || err == io.EOF {
			x.responseErr = io.EOF
		} else {
			x.responseErr = err
		}
	}
	x.response = buf.ReleaseMulti(x.response)
	x.responseWake.Broadcast()
	x.requestWake.Broadcast()
	x.access.Unlock()
}
