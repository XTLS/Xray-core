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

func NewSwitchClient(ctx context.Context, config *vless.Multiplex, network string, open func(context.Context) (context.Context, *buf.Link, error), openSwitch func(context.Context, []byte, net.Destination) (context.Context, *buf.Link, error)) *Client {
	if config == nil {
		config = &vless.Multiplex{}
	}
	return newClient(ctx, config, network, open, openSwitch, true)
}

type switchTokenKey struct{}

func ContextWithSwitchToken(ctx context.Context, token []byte) context.Context {
	return context.WithValue(ctx, switchTokenKey{}, append([]byte(nil), token...))
}

func SwitchTokenFromContext(ctx context.Context) []byte {
	token, _ := ctx.Value(switchTokenKey{}).([]byte)
	return append([]byte(nil), token...)
}

const (
	switchStateIdle = iota
	switchStateWait
	switchStateDial
	switchStateSwitched
	switchStateDisabled
	switchStateFatal
)

type clientSwitch struct {
	c   *Client
	car *carrier
	s   *Session
	ctx context.Context
	cfg *vless.Switch

	mu   sync.Mutex
	wrMu sync.Mutex
	st   int
	seen int64
	q    buf.MultiBuffer
	qn   int64
	link *buf.Link

	ack        chan [8]byte
	ready      chan struct{}
	cancel     chan struct{}
	wmu        sync.Mutex
	wake       chan struct{}
	once       sync.Once
	readyOnce  sync.Once
	cancelOnce sync.Once

	closed atomic.Bool
	done   chan struct{}
	timer  atomic.Pointer[time.Timer]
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
		c: c, car: s.parent, s: s, ctx: ctx, cfg: cfg,
		ack: make(chan [8]byte, 1), ready: make(chan struct{}),
		cancel: make(chan struct{}), wake: make(chan struct{}),
		done: make(chan struct{}),
	}
	car := s.parent
	car.Lock()
	if car.Closed() || s.phase != outputOpen || car.sessions[s.ID] != s || s.sw.Load() != nil {
		car.Unlock()
		return
	}
	s.sw.Store(sw)
	car.Unlock()
	if ms := cfg.GetAfterDelayMs(); ms > 0 {
		sw.timer.Store(time.AfterFunc(time.Duration(ms)*time.Millisecond, sw.tick))
		if sw.closed.Load() {
			sw.timer.Load().Stop()
		}
	}
}

func (sw *clientSwitch) markClosed() {
	sw.closed.Store(true)
	sw.once.Do(func() { close(sw.done) })
	if t := sw.timer.Load(); t != nil {
		t.Stop()
	}
	sw.poke()
}

func (sw *clientSwitch) poke() {
	sw.wmu.Lock()
	close(sw.wake)
	sw.wake = make(chan struct{})
	sw.wmu.Unlock()
}

func (sw *clientSwitch) wait() <-chan struct{} {
	sw.wmu.Lock()
	ch := sw.wake
	sw.wmu.Unlock()
	return ch
}

func (sw *clientSwitch) onControl(meta *FrameMetadata) {
	switch meta.SessionStatus {
	case SessionStatusSwitchAck:
		select {
		case sw.ack <- meta.Token:
		default:
		}
	case SessionStatusSwitchReady:
		sw.readyOnce.Do(func() { close(sw.ready) })
	case SessionStatusSwitchCancel:
		sw.cancelOnce.Do(func() { close(sw.cancel) })
	}
}

func (s *Session) onSwitchControl(meta *FrameMetadata) {
	if sw := s.sw.Load(); sw != nil {
		sw.onControl(meta)
	}
}

func (sw *clientSwitch) write(raw buf.MultiBuffer, mux func(buf.MultiBuffer) error) error {
	raw = prune(raw)
	for {
		sw.mu.Lock()
		if sw.closed.Load() {
			sw.mu.Unlock()
			buf.ReleaseMulti(raw)
			return io.ErrClosedPipe
		}
		switch sw.st {
		case switchStateIdle:
			sw.seen += int64(raw.Len())
			if after := sw.cfg.GetAfterBytes(); after == 0 || sw.seen < int64(after) {
				err := mux(raw)
				sw.mu.Unlock()
				return err
			}
			if sw.s.first {
				if err := mux(nil); err != nil {
					sw.mu.Unlock()
					buf.ReleaseMulti(raw)
					return err
				}
			}
			if !sw.startLocked() {
				st := sw.st
				sw.mu.Unlock()
				if st == switchStateFatal {
					buf.ReleaseMulti(raw)
					return io.ErrClosedPipe
				}
				return mux(raw)
			}
			n := int64(flowBytes(raw))
			if n > int64(sw.pendingLimit()) {
				sw.mu.Unlock()
				select {
				case <-sw.wait():
				case <-sw.done:
				}
				continue
			}
			if sw.qn+n > int64(sw.pendingLimit()) {
				sw.mu.Unlock()
				select {
				case <-sw.wait():
				case <-sw.done:
				}
				continue
			}
			sw.pushLocked(raw)
			closed := sw.closed.Load()
			sw.mu.Unlock()
			if closed {
				sw.drop()
			}
			return nil
		case switchStateWait, switchStateDial:
			n := int64(flowBytes(raw))
			if n > int64(sw.pendingLimit()) {
				sw.mu.Unlock()
				select {
				case <-sw.wait():
				case <-sw.done:
				}
				continue
			}
			if sw.qn+n > int64(sw.pendingLimit()) {
				sw.mu.Unlock()
				select {
				case <-sw.done:
					continue
				case <-sw.wait():
				}
				continue
			}
			sw.pushLocked(raw)
			closed := sw.closed.Load()
			sw.mu.Unlock()
			if closed {
				sw.drop()
			}
			return nil
		case switchStateSwitched:
			link := sw.link
			sw.mu.Unlock()
			if link == nil {
				buf.ReleaseMulti(raw)
				return io.ErrClosedPipe
			}
			sw.wrMu.Lock()
			err := link.Writer.WriteMultiBuffer(raw)
			if err == nil {
				err = flushWriter(link.Writer)
			}
			sw.wrMu.Unlock()
			if err != nil {
				sw.s.CloseWithError(err)
				return err
			}
			return nil
		case switchStateDisabled:
			sw.mu.Unlock()
			return mux(raw)
		default:
			sw.mu.Unlock()
			buf.ReleaseMulti(raw)
			return io.ErrClosedPipe
		}
	}
}

func (sw *clientSwitch) drain() {
	for {
		sw.mu.Lock()
		st := sw.st
		closed := sw.closed.Load()
		sw.mu.Unlock()
		if closed || st == switchStateIdle || st == switchStateSwitched || st == switchStateDisabled || st == switchStateFatal {
			return
		}
		select {
		case <-sw.wait():
		case <-sw.done:
			return
		}
	}
}

func (sw *clientSwitch) pushLocked(raw buf.MultiBuffer) {
	if len(raw) == 0 {
		return
	}
	n := int64(flowBytes(raw))
	if len(sw.q) == 0 {
		sw.q = raw
	} else {
		sw.q, _ = buf.MergeMulti(sw.q, raw)
	}
	sw.qn += n
}

func (sw *clientSwitch) tick() {
	sw.mu.Lock()
	if sw.closed.Load() || sw.st != switchStateIdle {
		sw.mu.Unlock()
		return
	}
	if sw.s.first {
		if err := sw.s.writeMux(nil); err != nil {
			sw.fallbackLocked()
			fatal := sw.st == switchStateFatal
			sw.mu.Unlock()
			if fatal {
				sw.s.CloseWithError(io.ErrClosedPipe)
			}
			return
		}
	}
	ok := sw.startLocked()
	fatal := sw.st == switchStateFatal
	sw.mu.Unlock()
	if !ok && fatal {
		sw.s.CloseWithError(io.ErrClosedPipe)
	}
}

func (sw *clientSwitch) startLocked() bool {
	if sw.st != switchStateIdle {
		return sw.st != switchStateDisabled && sw.st != switchStateFatal
	}
	if sw.closed.Load() || sw.car == nil || sw.c.tcp == nil || sw.c.openSwitch == nil {
		sw.fallbackLocked()
		return sw.st != switchStateDisabled && sw.st != switchStateFatal
	}
	f := buf.NewWithSize(256)
	meta := FrameMetadata{SessionID: sw.s.ID, SessionStatus: SessionStatusSwitchRequest, PendingLimit: sw.pendingLimit()}
	if err := meta.WriteTo(f); err != nil {
		f.Release()
		sw.fallbackLocked()
		return sw.st != switchStateDisabled && sw.st != switchStateFatal
	}
	sw.car.writeMutex.Lock()
	err := sw.car.writeAndUnlock(buf.MultiBuffer{f}, nil)
	if err != nil {
		sw.fallbackLocked()
		return sw.st != switchStateDisabled && sw.st != switchStateFatal
	}
	sw.st = switchStateWait
	go sw.run()
	return true
}

func (sw *clientSwitch) fallbackLocked() {
	if sw.cfg.Fallback {
		sw.st = switchStateDisabled
	} else {
		sw.st = switchStateFatal
	}
	sw.poke()
}

func (sw *clientSwitch) timeout() time.Duration {
	ms := sw.cfg.GetTimeoutMs()
	if ms < 100 {
		ms = vless.DefaultSwitchTimeoutMs
	}
	return time.Duration(ms) * time.Millisecond
}

func (sw *clientSwitch) pendingLimit() uint32 {
	n := sw.cfg.GetMaxPendingBytes()
	if n == 0 {
		n = vless.DefaultSwitchMaxPending
	}
	if n > vless.MaxSwitchPendingBytes {
		n = vless.MaxSwitchPendingBytes
	}
	return n
}

func (sw *clientSwitch) open(token []byte) (*buf.Link, error) {
	ctx, cancel := context.WithCancel(sw.ctx)
	stop := make(chan struct{})
	go func() {
		select {
		case <-sw.done:
			cancel()
		case <-sw.ctx.Done():
			cancel()
		case <-stop:
		}
	}()
	tick := time.AfterFunc(sw.timeout(), cancel)
	type opened struct {
		link *buf.Link
		err  error
	}
	ch := make(chan opened, 1)
	go func() {
		_, link, err := sw.c.openSwitch(ctx, token, sw.s.target)
		ch <- opened{link, err}
	}()
	intr := func(l *buf.Link) {
		if l != nil {
			common.Interrupt(l.Reader)
			common.Interrupt(l.Writer)
		}
	}
	fail := func(err error) (*buf.Link, error) {
		cancel()
		close(stop)
		return nil, err
	}
	select {
	case res := <-ch:
		if !tick.Stop() {
			intr(res.link)
			return fail(context.DeadlineExceeded)
		}
		if res.err != nil {
			intr(res.link)
			return fail(res.err)
		}
		if res.link == nil {
			return fail(io.ErrClosedPipe)
		}
		if err := ctx.Err(); err != nil {
			intr(res.link)
			return fail(err)
		}
		return res.link, nil
	case <-ctx.Done():
		err := ctx.Err()
		if !tick.Stop() {
			err = context.DeadlineExceeded
		}
		go func() {
			res := <-ch
			intr(res.link)
		}()
		return fail(err)
	}
}

func (sw *clientSwitch) run() {
	t := time.NewTimer(sw.timeout())
	defer t.Stop()
	var token [8]byte
	gotAck := false
	for !gotAck {
		select {
		case token = <-sw.ack:
			gotAck = true
		case <-sw.cancel:
			select {
			case token = <-sw.ack:
				gotAck = true
			default:
				sw.fail(true)
				return
			}
		case <-sw.done:
			sw.drop()
			return
		case <-sw.ctx.Done():
			select {
			case token = <-sw.ack:
				gotAck = true
			default:
				sw.fail(false)
				return
			}
		case <-sw.car.WaitClosed():
			select {
			case token = <-sw.ack:
				gotAck = true
			default:
				sw.fail(false)
				return
			}
		case <-t.C:
			select {
			case token = <-sw.ack:
				gotAck = true
			default:
				sw.fail(true)
				return
			}
		}
	}
	if sw.closed.Load() {
		sw.drop()
		return
	}
	if token == ([8]byte{}) {
		sw.fail(false)
		return
	}
	sw.mu.Lock()
	if sw.st != switchStateWait || sw.closed.Load() {
		sw.mu.Unlock()
		sw.drop()
		return
	}
	sw.st = switchStateDial
	sw.poke()
	sw.mu.Unlock()

	link, err := sw.open(token[:])
	if err != nil {
		sw.fail(false)
		return
	}
	if sw.closed.Load() {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		sw.drop()
		return
	}

	rt := time.NewTimer(sw.timeout())
	defer rt.Stop()
	select {
	case <-sw.ready:
	case <-sw.cancel:
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		sw.fail(false)
		return
	case <-sw.done:
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		sw.drop()
		return
	case <-sw.ctx.Done():
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		sw.fail(false)
		return
	case <-sw.car.WaitClosed():
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		sw.fail(false)
		return
	case <-rt.C:
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		sw.fail(false)
		return
	}
	sw.readyLink(link)
}

func (sw *clientSwitch) readyLink(link *buf.Link) {
	sw.mu.Lock()
	if sw.st != switchStateDial || sw.closed.Load() {
		sw.mu.Unlock()
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		sw.drop()
		return
	}
	car := sw.car
	car.Lock()
	if car.sessions[sw.s.ID] == sw.s {
		delete(car.sessions, sw.s.ID)
		delete(car.ready, sw.s.ID)
		if sw.s.phase == outputOpen {
			car.active--
		}
	}
	car.Unlock()
	sw.link = link
	sw.st = switchStateSwitched
	sw.poke()
	go func(l *buf.Link) {
		<-sw.done
		common.Interrupt(l.Reader)
		common.Interrupt(l.Writer)
	}(link)
	go sw.pump(sw.ctx, link)
	q := sw.q
	sw.q, sw.qn = nil, 0
	var err error
	if len(q) != 0 {
		sw.wrMu.Lock()
		err = link.Writer.WriteMultiBuffer(q)
		if err == nil {
			err = flushWriter(link.Writer)
		}
		sw.wrMu.Unlock()
	}
	if err != nil {
		sw.st = switchStateFatal
		sw.mu.Unlock()
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		sw.s.CloseWithError(err)
		return
	}
	sw.mu.Unlock()
}

func closeWrite(w buf.Writer) bool {
	cw, ok := w.(interface{ CloseWrite() error })
	if !ok {
		return false
	}
	err := cw.CloseWrite()
	return err == nil
}

func flushWriter(w buf.Writer) error {
	if f, ok := w.(interface{ Flush() error }); ok {
		return f.Flush()
	}
	return nil
}

func (sw *clientSwitch) pump(ctx context.Context, link *buf.Link) {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if !mb.IsEmpty() {
			if werr := sw.s.output.WriteMultiBuffer(mb); werr != nil {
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

func (sw *clientSwitch) drop() {
	sw.mu.Lock()
	q := sw.q
	sw.q, sw.qn = nil, 0
	sw.mu.Unlock()
	buf.ReleaseMulti(q)
}

func (sw *clientSwitch) halfClose() bool {
	sw.mu.Lock()
	if sw.closed.Load() || sw.st != switchStateSwitched {
		sw.mu.Unlock()
		return false
	}
	link := sw.link
	sw.mu.Unlock()
	if link == nil {
		sw.s.CloseWithError(nil)
		return true
	}
	sw.wrMu.Lock()
	ok := closeWrite(link.Writer)
	sw.wrMu.Unlock()
	if !ok {
		sw.s.CloseWithError(nil)
	}
	return true
}

func (sw *clientSwitch) fail(fallback bool) {
	sw.mu.Lock()
	if sw.closed.Load() || sw.st == switchStateFatal || sw.st == switchStateSwitched || sw.st == switchStateDisabled {
		q := sw.q
		sw.q, sw.qn = nil, 0
		sw.mu.Unlock()
		buf.ReleaseMulti(q)
		return
	}
	var err error
	if fallback && sw.cfg.Fallback {
		q := sw.q
		if len(q) != 0 {
			err = sw.s.writeMux(q)
		}
		sw.q, sw.qn = nil, 0
		sw.st = switchStateDisabled
		sw.poke()
	} else {
		buf.ReleaseMulti(sw.q)
		sw.q, sw.qn = nil, 0
		sw.st = switchStateFatal
		sw.poke()
	}
	fatal := sw.st == switchStateFatal
	sw.mu.Unlock()
	if err != nil {
		sw.s.CloseWithError(err)
		return
	}
	if fatal {
		sw.s.CloseWithError(io.ErrClosedPipe)
	}
}

const (
	switchPendingTTL      = 60 * time.Second
	maxSwitchPendingCount = 4096
	maxSwitchPendingUser  = 1024
)

type switchPending struct {
	w       *ServerWorker
	session *Session
	user    [16]byte
	limit   uint32
	expires time.Time
	timer   *time.Timer
}

var switchTokens = struct {
	sync.Mutex
	m         map[[8]byte]*switchPending
	bySession map[*Session][8]byte
}{
	m:         make(map[[8]byte]*switchPending),
	bySession: make(map[*Session][8]byte),
}

func registerSwitchPending(token [8]byte, p *switchPending) (ok bool, full bool) {
	switchTokens.Lock()
	defer switchTokens.Unlock()
	if _, exists := switchTokens.m[token]; exists {
		return false, false
	}
	oldToken, replacing := switchTokens.bySession[p.session]
	if !replacing {
		if len(switchTokens.m) >= maxSwitchPendingCount {
			return false, true
		}
		count := 0
		for _, q := range switchTokens.m {
			if q.user == p.user {
				count++
			}
		}
		if count >= maxSwitchPendingUser {
			return false, true
		}
	}
	if replacing {
		if old := switchTokens.m[oldToken]; old != nil {
			delete(switchTokens.m, oldToken)
			if old.timer != nil {
				old.timer.Stop()
			}
		}
	}
	switchTokens.m[token] = p
	switchTokens.bySession[p.session] = token
	return true, false
}

func removeSwitchPending(token [8]byte, p *switchPending) {
	switchTokens.Lock()
	removed := false
	if switchTokens.m[token] == p {
		delete(switchTokens.m, token)
		if switchTokens.bySession[p.session] == token {
			delete(switchTokens.bySession, p.session)
		}
		removed = true
	}
	switchTokens.Unlock()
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
	switchTokens.Lock()
	p := switchTokens.m[k]
	if p == nil || p.user != user {
		switchTokens.Unlock()
		return nil
	}
	delete(switchTokens.m, k)
	if switchTokens.bySession[p.session] == k {
		delete(switchTokens.bySession, p.session)
	}
	switchTokens.Unlock()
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
		return nil
	}
	w.RLock()
	s := w.sessions[meta.SessionID]
	live := s != nil && s.phase == outputOpen && s.flow != nil && s.flow.binding == s && s.target.Network == net.Network_TCP && s.flow.GlobalID == ([8]byte{})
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

type switchSink struct {
	writer buf.Writer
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
	s := &switchSink{writer: link.Writer, limit: limit, done: make(chan struct{})}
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
		if err := flushWriter(s.writer); err != nil {
			s.abort(err)
			return
		}
	}
}

func (s *switchSink) enqueue(data buf.MultiBuffer, limit int32) error {
	n := flowBytes(data)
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

func (s *switchSink) enqueueInitial(data buf.MultiBuffer) error {
	if len(data) == 0 {
		return nil
	}
	n := flowBytes(data)
	s.mu.Lock()
	defer s.mu.Unlock()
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
	if len(s.queue) == 0 {
		s.queue = data
	} else {
		s.queue, _ = buf.MergeMulti(s.queue, data)
	}
	s.queued += n
	s.wake.Signal()
	return nil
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

func (w *ServerWorker) activateSwitch(s *Session, sink *switchSink) error {
	x := s.flow
	if x == nil {
		return errors.New("switch without inbound flow")
	}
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
	x.requestWake.Broadcast()
	if len(pending) != 0 {
		if err := sink.enqueueInitial(pending); err != nil {
			return err
		}
	}
	return nil
}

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
	if x := s.flow; x != nil {
		x.access.Lock()
		max := x.limit
		x.access.Unlock()
		if max > 0 && limit > max {
			limit = max
		}
	}
	sink := newSwitchSink(link, limit)
	defer func() {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
	}()
	sink.start()
	if err := w.activateSwitch(s, sink); err != nil {
		sink.abort(err)
		s.flow.abortSwitch(sink, err)
		_ = w.sendSwitchControl(s.ID, SessionStatusSwitchCancel, [8]byte{})
		return err
	}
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
		if x.limit < 0 || flowBytes(x.request) <= x.limit {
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
