package multiplex

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/xudp"
)

// Session has one physical owner. Parent guards phase and registry identity;
// Flow is immutable after publication; its retained route can outlive this ID.
type Session struct {
	input     buf.Reader
	output    buf.Writer
	parent    *carrier
	parentMu  sync.RWMutex
	ID        uint16
	target    net.Destination
	globalID  [8]byte
	inbound   *session.Inbound
	first     bool
	endFailed bool // immutable after the first local terminal transition
	phase     byte
	done      chan struct{}
	flow      *inboundFlow
	producer  sync.Mutex

	writingResponse atomic.Bool
	sw              atomic.Pointer[clientSwitch]
	switchOn        atomic.Bool
	switchAck       atomic.Bool
	switchUser      [16]byte
}

const (
	outputStarting = iota
	outputOpen
	outputDone
)

// NewSession prepares initiating metadata before any physical admission lock.
func NewSession(ctx context.Context, link *buf.Link) *Session {
	var target net.Destination
	if outbounds := session.OutboundsFromContext(ctx); len(outbounds) > 0 {
		target = outbounds[len(outbounds)-1].Target
	}
	s := &Session{
		input: link.Reader, output: link.Writer, target: target,
		globalID: xudp.GetGlobalID(ctx), first: true,
	}
	if session.IsReverseMuxFromContext(ctx) {
		s.inbound = session.InboundFromContext(ctx)
	}
	return s
}

func (s *Session) owner() *carrier {
	s.parentMu.RLock()
	c := s.parent
	s.parentMu.RUnlock()
	return c
}

func (s *Session) reparent(c *carrier) {
	s.parentMu.Lock()
	s.parent = c
	s.parentMu.Unlock()
}

// Initiating input is serial; native server callbacks are serialized per offer.
// Existing producers own DATA through direct physical admission.
func (s *Session) WriteMultiBuffer(raw buf.MultiBuffer) error {
	if sw := s.sw.Load(); sw != nil {
		return sw.write(raw, s.writeMux)
	}
	if s.flow != nil && !s.owner().client {
		raw = prune(raw)
		s.producer.Lock()
		defer s.producer.Unlock()
		return s.writeMuxLocked(raw)
	}
	return s.writeMux(raw)
}

func (s *Session) writeMux(raw buf.MultiBuffer) error {
	if !s.owner().client {
		s.producer.Lock()
		defer s.producer.Unlock()
	}
	return s.writeMuxLocked(raw)
}

func (s *Session) sendKeep() {
	c := s.owner()
	if c == nil || c.Closed() {
		return
	}
	c.writeMutex.Lock()
	frames, err := keepFrame(s)
	c.writeAndUnlock(frames, err)
}

func (s *Session) writeMuxLocked(raw buf.MultiBuffer) error {
	defer func() { buf.ReleaseMulti(raw) }()
	c := s.owner()
	for {
		c.writeMutex.Lock()
		c.RLock()
		live := !c.Closed() && s.phase == outputOpen && c.sessions[s.ID] == s
		c.RUnlock()
		var frames buf.MultiBuffer
		var err error
		if live {
			frames, err = s.encodeBatch(&raw)
		}
		if err = c.writeAndUnlock(frames, err); err != nil {
			return err
		}
		if !live {
			if next := s.owner(); next != c && !next.Closed() {
				c = next
				continue
			}
			return io.ErrClosedPipe
		}
		if len(raw) == 0 {
			return nil
		}
	}
}

func (s *Session) writePayload(data buf.MultiBuffer) error {
	// The flow validates server admission for this immutable binding.
	x := s.flow
	if x == nil {
		c := s.owner()
		c.RLock()
		live := s.phase == outputOpen || s.phase == outputStarting
		if live {
			s.writingResponse.Store(true)
		}
		c.RUnlock()
		if !live {
			buf.ReleaseMulti(data)
			return io.ErrClosedPipe
		}
		defer s.writingResponse.Store(false)
		if sw := s.sw.Load(); sw != nil {
			sw.observe(data)
		}
		return s.output.WriteMultiBuffer(data)
	}
	err := x.accept(data, s)
	if err != nil {
		buf.ReleaseMulti(data)
	}
	return err
}

func (s *Session) Close() error {
	if s.owner().client {
		s.close(true)
		return nil
	}
	s.producer.Lock()
	defer s.producer.Unlock()
	s.close(false)
	return nil
}
func (s *Session) Interrupt()                  { s.close(true) }
func (s *Session) WaitClosed() <-chan struct{} { return s.done }

func (s *Session) CloseWithError(err error) { s.close(err != nil) }

func (s *Session) close(failed bool) { s.seal(failed, true) }
func (s *Session) abort()            { s.seal(false, false) }

func (s *Session) seal(failed, local bool) {
	if sw := s.sw.Load(); sw != nil {
		sw.close()
	}
	x := s.flow
	if x != nil {
		x.access.Lock()
		defer x.access.Unlock()
	}
	for {
		c := s.owner()
		c.Lock()
		if s.owner() != c {
			c.Unlock()
			continue
		}
		s.closeLocked(c, x, failed, local)
		c.Unlock()
		return
	}
}

func (s *Session) rebind(car *carrier) bool {
	x := s.flow
	if x != nil {
		x.access.Lock()
		defer x.access.Unlock()
	}
	old := s.owner()
	if old == car {
		return true
	}
	old.writeMutex.Lock()
	old.Lock()
	if s.phase != outputOpen || old.sessions[s.ID] != s {
		old.Unlock()
		old.writeMutex.Unlock()
		return false
	}
	delete(old.sessions, s.ID)
	if old.ready[s.ID] == s {
		delete(old.ready, s.ID)
	}
	old.active--
	car.Lock()
	admitted := car.admitLocked(s)
	car.Unlock()
	if !admitted {
		old.sessions[s.ID] = s
		old.active++
		old.Unlock()
		old.writeMutex.Unlock()
		return false
	}
	s.reparent(car)
	old.Unlock()
	old.writeMutex.Unlock()
	if x != nil {
		x.switched = true
	}
	s.dropSwitch()
	return true
}

func (s *Session) closeLocked(c *carrier, x *inboundFlow, failed, local bool) {
	first := s.phase != outputDone
	// A borrowed peer pointer must not rewrite a client's first terminal state.
	if !first && (local || c.client) {
		return
	}
	registered := c.sessions[s.ID] == s
	if s.phase == outputOpen && registered {
		c.active--
	}
	s.phase = outputDone
	// A terminal row retained in the registry owns a pending END.
	if registered && local && !c.Closed() {
		s.endFailed = failed
		c.queueReadyLocked(s)
	} else if registered {
		delete(c.ready, s.ID)
		delete(c.sessions, s.ID)
	}
	if first {
		s.dropSwitch()
		if s.done != nil {
			close(s.done)
		}
		if x != nil && x.binding == s {
			x.binding = nil
			if x.GlobalID == [8]byte{} {
				if x.requestErr == nil {
					x.requestErr = io.EOF
				}
				x.responseErr = io.ErrClosedPipe
				x.response = buf.ReleaseMulti(x.response)
				x.responseWake.Broadcast()
			} else {
				x.Expire = time.Now().Add(time.Minute)
			}
			x.requestWake.Broadcast()
		}
	}
}

var XUDPManager = struct {
	sync.Mutex
	Map map[[8]byte]*inboundFlow
}{Map: make(map[[8]byte]*inboundFlow)}

func init() { time.AfterFunc(time.Minute, scheduleXUDPSweep) }

func scheduleXUDPSweep() {
	sweepXUDP(time.Now())
	time.AfterFunc(time.Minute, scheduleXUDPSweep)
}

func sweepXUDP(now time.Time) {
	var expired []*inboundFlow
	XUDPManager.Lock()
	for id, x := range XUDPManager.Map {
		x.access.Lock()
		if x.binding == nil && !x.Expire.IsZero() && now.After(x.Expire) {
			expired = append(expired, x)
			delete(XUDPManager.Map, id)
		}
		x.access.Unlock()
	}
	XUDPManager.Unlock()
	for _, x := range expired {
		errors.LogDebug(context.Background(), "XUDP del ", x.GlobalID)
		x.expire()
	}
}
