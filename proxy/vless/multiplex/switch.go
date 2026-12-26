package multiplex

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless"
)

const switchIdle = 5 * time.Minute

type clientSwitch struct {
	client   *Client
	session  *Session
	ctx      context.Context
	sniff    tlsSniff
	mu       sync.Mutex
	car      *carrier
	old      *carrier
	ready    bool
	hinted   bool
	switched bool
	failed   bool
	closed   atomic.Bool
	hint     atomic.Bool
}

func (c *Client) attachSwitch(ctx context.Context, s *Session) {
	if c.openSwitch == nil {
		return
	}
	s.sw.Store(&clientSwitch{client: c, session: s, ctx: ctx})
}

func (sw *clientSwitch) observe(data buf.MultiBuffer) {
	if sw.closed.Load() {
		return
	}
	for _, b := range data {
		if b != nil && b.Len() != 0 && sw.sniff.feed(b.Bytes()) {
			go sw.prepare()
			return
		}
	}
}

func (sw *clientSwitch) prepare() {
	ctx, link, err := sw.client.openSwitch(sw.ctx, sw.session.target)
	if err != nil {
		errors.LogDebug(sw.ctx, "failed to open switch connection: ", err)
		sw.mu.Lock()
		sw.failed = true
		sw.mu.Unlock()
		return
	}
	sw.mu.Lock()
	if sw.closed.Load() {
		sw.mu.Unlock()
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return
	}
	sw.car = newCarrier(ctx, *link, switchIdle, true)
	sw.car.dedicated = true
	go sw.car.run(ctx, nil)
	sw.ready = true
	sw.mu.Unlock()
}

func (sw *clientSwitch) takeHint() bool { return sw.hint.CompareAndSwap(true, false) }

func (sw *clientSwitch) write(raw buf.MultiBuffer, mux func(buf.MultiBuffer) error) error {
	sw.mu.Lock()
	if sw.switched {
		car := sw.car
		sw.mu.Unlock()
		return sw.send(car, raw)
	}
	if !sw.ready || sw.failed || sw.closed.Load() || sw.car == nil || sw.car.Closed() {
		if sw.ready && sw.car != nil && sw.car.Closed() {
			sw.failed = true
		}
		sw.mu.Unlock()
		return mux(raw)
	}
	if !sw.hinted {
		sw.hinted = true
		sw.hint.Store(true)
	}
	sw.mu.Unlock()
	return mux(raw)
}

// The confirmation rides the next downlink, so the bind travels alone.
func (sw *clientSwitch) ack() {
	sw.mu.Lock()
	if !sw.ready || sw.switched || sw.failed || sw.closed.Load() {
		sw.mu.Unlock()
		return
	}
	sw.mu.Unlock()
	sw.session.producer.Lock()
	defer sw.session.producer.Unlock()
	sw.bindSend(nil, nil)
}

func (sw *clientSwitch) bindSend(raw buf.MultiBuffer, mux func(buf.MultiBuffer) error) error {
	s := sw.session
	sw.mu.Lock()
	if sw.switched {
		car := sw.car
		sw.mu.Unlock()
		return sw.send(car, raw)
	}
	if sw.failed || sw.closed.Load() || sw.car == nil {
		sw.mu.Unlock()
		return sw.fallback(raw, mux)
	}
	car := sw.car
	old := s.owner()
	if !s.rebind(car) {
		sw.failed = true
		car.Close()
		sw.mu.Unlock()
		return sw.fallback(raw, mux)
	}
	sw.old = old
	sw.switched = true
	sw.mu.Unlock()
	old.moved.Store(s.ID, s)
	errors.LogDebug(sw.ctx, "switch session ", s.ID)
	return sw.send(car, raw)
}

func (sw *clientSwitch) fallback(raw buf.MultiBuffer, mux func(buf.MultiBuffer) error) error {
	if len(raw) == 0 {
		return nil
	}
	if mux == nil {
		buf.ReleaseMulti(raw)
		return io.ErrClosedPipe
	}
	return mux(raw)
}

func (sw *clientSwitch) send(car *carrier, raw buf.MultiBuffer) error {
	s := sw.session
	defer func() { buf.ReleaseMulti(raw) }()
	for {
		car.writeMutex.Lock()
		var frames buf.MultiBuffer
		var err error
		switch {
		case car.Closed():
			err = io.ErrClosedPipe
		case len(raw) == 0:
			frames, err = keepFrame(s)
		default:
			frames, err = s.encodeBatch(&raw)
		}
		if err = car.writeAndUnlock(frames, err); err != nil {
			return err
		}
		if len(raw) == 0 {
			return nil
		}
	}
}

func (sw *clientSwitch) close() {
	sw.mu.Lock()
	sw.closed.Store(true)
	if !sw.switched {
		sw.failed = true
	}
	car, old, moved := sw.car, sw.old, sw.switched
	sw.mu.Unlock()
	if moved {
		old.moved.Delete(sw.session.ID)
	} else if car != nil {
		car.Close()
	}
}

type switchKey struct {
	user [16]byte
	id   uint16
}

var switchTable = struct {
	sync.Mutex
	m map[switchKey]*Session
}{m: make(map[switchKey]*Session)}

func switchUser(ctx context.Context) ([16]byte, bool) {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil {
		return [16]byte{}, false
	}
	account, ok := inbound.User.Account.(*vless.MemoryAccount)
	if !ok || account.ID == nil {
		return [16]byte{}, false
	}
	return account.ID.UUID(), true
}

func (w *ServerWorker) registerSwitch(ctx context.Context, s *Session) {
	user, ok := switchUser(ctx)
	if !ok {
		return
	}
	s.switchUser = user
	s.switchOn.Store(true)
	key := switchKey{user, s.ID}
	switchTable.Lock()
	if switchTable.m[key] == nil {
		switchTable.m[key] = s
	}
	switchTable.Unlock()
	w.RLock()
	live := !w.Closed() && s.phase == outputOpen
	w.RUnlock()
	if !live {
		s.dropSwitch()
	}
}

func (s *Session) dropSwitch() {
	if !s.switchOn.CompareAndSwap(true, false) {
		return
	}
	key := switchKey{s.switchUser, s.ID}
	switchTable.Lock()
	if switchTable.m[key] == s {
		delete(switchTable.m, key)
	}
	switchTable.Unlock()
}

func AcceptSwitch(ctx context.Context, link *buf.Link) error {
	user, ok := switchUser(ctx)
	if !ok {
		return errors.New("switch connection without account")
	}
	reader := &buf.BufferedReader{Reader: link.Reader}
	var meta FrameMetadata
	if err := meta.Unmarshal(reader, false); err != nil {
		if errors.Cause(err) == io.EOF {
			return nil
		}
		return errors.New("failed to read switch frame").Base(err)
	}
	if meta.SessionStatus != SessionStatusKeep {
		return errors.New("invalid switch frame")
	}
	switchTable.Lock()
	s := switchTable.m[switchKey{user, meta.SessionID}]
	switchTable.Unlock()
	if s == nil {
		return errors.New("no switch session ", meta.SessionID)
	}
	car := newCarrier(ctx, *link, switchIdle, false)
	car.dedicated = true
	if !s.rebind(car) {
		car.Close()
		return errors.New("failed to bind switch connection")
	}
	errors.LogDebug(ctx, "switch take over ", s.ID)
	go func() {
		defer func() { buf.ReleaseMulti(reader.Buffer) }()
		if meta.Option.Has(OptionData) {
			if err := copyFramePayload(reader, s, meta.Target); err != nil {
				errors.LogInfoInner(ctx, err, "failed to read switch payload")
				car.Close()
				return
			}
		}
		car.serve(ctx, nil, reader)
	}()
	<-car.WaitClosed()
	return nil
}

func flushWriter(w buf.Writer) error {
	if f, ok := w.(interface{ Flush() error }); ok {
		return f.Flush()
	}
	return nil
}
