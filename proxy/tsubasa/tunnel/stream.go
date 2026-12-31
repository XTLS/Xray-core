package tunnel

import (
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

const (
	// Default flow control windows. The window of a stream grows if its reader keeps up.
	connectionWindow = 32 << 20
	streamWindow     = 8 << 20
	maxStreamWindow  = connectionWindow / 2

	// maxPending limits the unsent data that a stream buffers.
	maxPending = 512 << 10

	// A stream has precedence until it has sent this much without a pause, because somebody may be waiting for
	// it.
	urgent = 64 << 10

	maxDatagramsIn = 1024

	datagramPrefix = "udp:"
)

var (
	ErrReset  = errors.New("tsubasa: the peer has reset the stream")
	errClosed = errors.New("tsubasa: the stream is closed")
)

// Stream is a byte stream to a target or, if IsFlow is true, a flow of datagrams. It implements buf.Reader and
// buf.Writer. In a flow each buffer is one datagram.
type Stream struct {
	mux    *Mux
	id     uint64
	target string // without datagramPrefix
	flow   bool   // carries datagrams

	// The fields below are guarded by the lock of mux.
	readable, writable sync.Cond
	err                error

	// Sending.
	started   bool // there is something to send, or the target is to be connected already
	opened    bool // the OPEN frame has been sent
	queued    bool // in the list of streams waiting to send
	pending   buf.MultiBuffer
	size      int    // bytes in pending
	sent      uint64 // bytes sent
	credit    uint64 // the offset up to which the peer accepts data
	creditAt  uint64 // the value of sent when the last CREDIT arrived
	credited  bool   // a CREDIT has arrived
	unacked   int    // bytes sent that are not known to have arrived
	burst     int    // bytes sent since the last pause
	restAt    time.Time
	closing   bool // CloseWrite has been called
	finSent   bool
	finAcked  bool
	resetSent bool

	// Receiving.
	arrived    buf.MultiBuffer // in order, and not read yet
	unread     int
	ahead      []segment
	received   uint64 // the offset below which all data has arrived
	highest    uint64
	read       uint64
	window     uint64
	granted    uint64
	grantAt    time.Time
	fin        bool
	finAt      uint64
	discarding bool // received data is dropped, because nobody reads it
}

// segment is data received after a gap.
type segment struct {
	offset uint64
	data   []byte
}

func newStream(m *Mux, id uint64, target string) *Stream {
	s := &Stream{
		mux: m, id: id, credit: m.peerWindow, window: streamWindow, granted: streamWindow,
	}
	s.readable.L, s.writable.L = &m.mu, &m.mu
	s.setTarget(target)
	return s
}

func (s *Stream) setTarget(target string) {
	s.target, s.flow = strings.CutPrefix(target, datagramPrefix)
}

// Target returns the target as host:port.
func (s *Stream) Target() string { return s.target }

// IsFlow reports whether the stream carries datagrams.
func (s *Stream) IsFlow() bool { return s.flow }

// Start opens the stream at the peer even if nothing has been written to it.
func (s *Stream) Start() {
	s.mux.mu.Lock()
	defer s.mux.mu.Unlock()
	s.started = true
	s.mux.queue(s)
}

// WriteMultiBuffer implements buf.Writer.
func (s *Stream) WriteMultiBuffer(mb buf.MultiBuffer) error {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	for s.err == nil && !s.closing && !s.flow && s.size >= maxPending {
		s.writable.Wait()
	}
	if s.err != nil || s.closing {
		buf.ReleaseMulti(mb)
		if s.err != nil {
			return s.err
		}
		return errClosed
	}
	s.started = true
	if s.flow {
		for _, b := range mb {
			m.queueDatagram(s, b)
		}
		m.queue(s)
		return nil
	}
	for _, b := range mb {
		if b.IsEmpty() {
			b.Release()
			continue
		}
		s.size += int(b.Len())
		s.pending = append(s.pending, b)
	}
	m.queue(s)
	return nil
}

// ReadMultiBuffer implements buf.Reader.
func (s *Stream) ReadMultiBuffer() (buf.MultiBuffer, error) {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	for len(s.arrived) == 0 {
		switch {
		case s.fin && (s.flow || s.received >= s.finAt):
			return nil, io.EOF
		case s.err != nil:
			return nil, s.err
		case s.discarding:
			return nil, errClosed
		}
		s.readable.Wait()
	}
	mb, n := s.arrived, s.unread
	s.arrived, s.unread = nil, 0
	if !s.flow {
		s.read += uint64(n)
		m.consume(n)
		s.extendWindow()
	}
	m.removeIfDone(s)
	return mb, nil
}

// extendWindow extends the flow control window if enough has been read.
func (s *Stream) extendWindow() {
	if s.fin || s.discarding || s.read+s.window < s.granted+s.window/4 {
		return
	}
	now := time.Now()
	if !s.grantAt.IsZero() && now.Sub(s.grantAt) < 2*s.mux.rtt {
		s.window = min(2*s.window, maxStreamWindow)
	}
	s.granted, s.grantAt = s.read+s.window, now
	s.mux.control = append(s.mux.control, control{kind: encoding.MuxCredit, id: s.id, value: s.granted})
	s.mux.signal()
}

// CloseWrite closes the sending direction: the peer receives what has been written, and then EOF.
func (s *Stream) CloseWrite() {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	if !s.closing {
		s.closing, s.started = true, true
		s.writable.Broadcast()
		m.queue(s)
	}
}

// CloseRead drops everything that is received from now on. If the peer keeps sending it is told to stop.
func (s *Stream) CloseRead() {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	s.discard()
	m.removeIfDone(s)
}

// Abort resets the stream and drops unsent data. It does nothing if the stream has finished.
func (s *Stream) Abort() {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.err != nil || s.finSent && s.fin && s.received >= s.finAt {
		s.discard()
		return
	}
	code := byte(encoding.ResetEnded)
	if !m.isLocal(s.id) && s.sent == 0 && s.size == 0 {
		code = encoding.ResetFailed // nothing has come from the target
	}
	m.reset(s, code)
	s.fail(errClosed)
	m.removeIfDone(s)
}

// discard drops received data, now and in the future.
func (s *Stream) discard() {
	s.discarding = true
	buf.ReleaseMulti(s.arrived)
	s.arrived, s.unread, s.ahead = nil, 0, nil
	if !s.flow && s.highest > s.read {
		s.mux.consume(int(s.highest - s.read))
		s.read = s.highest
	}
	s.readable.Broadcast()
}

// fail ends both directions with an error.
func (s *Stream) fail(err error) {
	if s.err == nil {
		s.err = err
	}
	buf.ReleaseMulti(s.pending)
	s.pending, s.size = nil, 0
	s.discard()
	s.writable.Broadcast()
}

// put handles received data, which it copies.
func (s *Stream) put(offset uint64, data []byte, last bool) {
	end := offset + uint64(len(data))
	if last && !s.fin {
		s.fin, s.finAt = true, end
	}
	switch {
	case end <= s.received:
	case offset > s.received:
		i := sort.Search(len(s.ahead), func(i int) bool { return s.ahead[i].offset >= offset })
		s.ahead = append(s.ahead, segment{})
		copy(s.ahead[i+1:], s.ahead[i:])
		s.ahead[i] = segment{offset, append([]byte(nil), data...)}
	default:
		s.append(data[s.received-offset:])
		n := 0
		for ; n < len(s.ahead) && s.ahead[n].offset <= s.received; n++ {
			if have := s.received - s.ahead[n].offset; have < uint64(len(s.ahead[n].data)) {
				s.append(s.ahead[n].data[have:])
			}
			s.ahead[n] = segment{}
		}
		if s.ahead = s.ahead[n:]; len(s.ahead) == 0 {
			s.ahead = nil
		}
	}
	if len(s.arrived) > 0 || s.fin && s.received >= s.finAt {
		s.readable.Broadcast()
	}
}

func (s *Stream) append(data []byte) {
	s.received += uint64(len(data))
	s.unread += len(data)
	s.arrived = buf.MergeBytes(s.arrived, data)
}

// putDatagram handles a received datagram, which it copies. If the reader is too slow the oldest are dropped.
func (s *Stream) putDatagram(data []byte) {
	if s.discarding || s.err != nil || !s.flow && s.target != "" {
		return
	}
	if len(s.arrived) >= maxDatagramsIn {
		s.arrived, _ = dropFirst(s.arrived)
	}
	b := buf.NewWithSize(int32(len(data)))
	b.Write(data)
	s.arrived = append(s.arrived, b)
	s.readable.Broadcast()
}

func dropFirst(mb buf.MultiBuffer) (buf.MultiBuffer, bool) {
	mb, b := buf.SplitFirst(mb)
	b.Release()
	return mb, b != nil
}

// sendable reports whether the stream has anything to send right now.
func (s *Stream) sendable() bool {
	switch {
	case s.err != nil || s.resetSent || !s.started:
		return false
	case !s.opened:
		return true
	case s.size > 0:
		return s.sendWindow() > 0
	}
	return s.closing && !s.finSent
}

// sendWindow returns how much the stream may send. While the peer has not extended the window of the stream,
// that is limited to a quarter of the connection's credit: maybe nobody reads the stream, and others need
// credit too.
func (s *Stream) sendWindow() uint64 {
	left := s.mux.credit - s.mux.sentAll
	limit := min(s.credit, s.creditAt+(s.sent-s.creditAt+left)/4)
	if limit <= s.sent {
		return 0
	}
	return min(limit-s.sent, left)
}

// done reports whether both directions have finished.
func (s *Stream) done() bool {
	out := s.finAcked && s.unacked == 0 || s.err != nil
	in := s.fin && (s.flow || s.received >= s.finAt) && len(s.arrived) == 0 || s.err != nil
	return out && in
}
