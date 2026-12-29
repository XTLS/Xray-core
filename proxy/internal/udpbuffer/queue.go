package udpbuffer

import (
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// Reserve backing storage only on demand. A credit covers one 32 KiB Go
// allocation. Do not retain an 8 KiB managed buffer for each tiny datagram.
const (
	pageBytes  = 32 << 10
	perFlow    = (24 << 20) / pageBytes
	perProcess = (96 << 20) / pageBytes
	// A full input sample in under 8 ms (over 4000 packets/s)
	// bypasses smoothing for the next two sampling intervals.
	samplePackets = 32
	samplePeriod  = 8 * time.Millisecond
)

var process = make(chan struct{}, perProcess)

type page struct {
	next          *page
	start, end, n int
	source        [96]*net.Destination
	ends          [96]uint16
	data          [30 << 10]byte
}

func (p *page) fits(b *buf.Buffer) bool {
	return p != nil && p.n < len(p.ends) && p.end+int(b.Len()) <= len(p.data)
}

func (p *page) put(b *buf.Buffer) {
	p.end += copy(p.data[p.end:], b.Bytes())
	p.ends[p.n] = uint16(p.end)
	p.source[p.n] = b.UDP
	p.n++
}

func (p *page) get() buf.MultiBuffer {
	i := p.start
	var lo uint16
	if i > 0 {
		lo = p.ends[i-1]
	}
	b := buf.New()
	copy(b.Extend(int32(p.ends[i]-lo)), p.data[lo:p.ends[i]])
	b.UDP = p.source[i]
	p.source[i] = nil
	p.start++
	return buf.MultiBuffer{b}
}

// The per-flow sender invokes this probe serially, never under a lock.
// Stop as soon as the receive queue grows again, allowing a small amount
// of accounting jitter. The spare third is for newly arriving packets.
type pressureProbe struct {
	conn *net.UDPConn
	low  int
}

func (s *pressureProbe) room() bool {
	used, size, ok := receiveSpace(s.conn)
	return ok && s.check(used, size)
}

func (s *pressureProbe) check(used, size int) bool {
	if used < 0 || size < 1<<20 || used >= size-size/3 {
		return false
	}
	if s.low < 0 || used < s.low {
		s.low = used
	}
	return used-s.low < min(64<<10, size/64)
}

type queue struct {
	// window is assigned before the first read. Only the producer can
	// relax it. The consumer may re-arm it after exclusive handback.
	raw     *net.UDPConn
	window  packetSink
	relaxed bool

	mu                 sync.Mutex
	ready, space, done chan struct{}
	credits            chan struct{}
	limit              int
	// A single unmodified hand-off slot also works when other flows hold all
	// credits. Paged data follows it in FIFO order.
	first                buf.MultiBuffer
	head, tail           *page
	blocks, pending      int
	arrivals             uint32
	lastBatch, busyUntil time.Time
	waiting, resume      bool
	closed               bool
	err                  error
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// push takes ownership even on shutdown. A false result tells the feeder
// to stop reading. When the consumer has caught up and is waiting, we can
// give it the next packet and transfer exclusive read ownership back.
// At capacity wait for space without evicting packets.
func (q *queue) push(mb buf.MultiBuffer, canResume bool) bool {
	compact := len(mb) == 1 && mb[0].Len() <= buf.Size
	reserved := false
	q.mu.Lock()
	for {
		if q.closed {
			q.mu.Unlock()
			if reserved {
				<-q.credits
			}
			buf.ReleaseMulti(mb)
			return false
		}
		if q.first == nil && q.head == nil {
			q.first = mb
			q.resume = canResume && q.waiting
			if reserved {
				<-q.credits
			}
			break
		}
		if compact && !reserved && q.tail.fits(mb[0]) {
			q.tail.put(mb[0])
			buf.ReleaseMulti(mb)
			break
		}
		if reserved {
			p := new(page)
			if q.tail == nil {
				q.head = p
			} else {
				q.tail.next = p
			}
			q.tail = p
			q.blocks++
			p.put(mb[0])
			buf.ReleaseMulti(mb)
			break
		}
		var acquire chan struct{}
		if compact && q.blocks < q.limit {
			acquire = q.credits
			select {
			case acquire <- struct{}{}:
				reserved = true
				continue
			default:
			}
		}
		// If the shared budget is exhausted, let the original writer use
		// its full byte limit again. It might already be blocked.
		// Never take a transport lock while holding the queue lock.
		if q.window != nil && !q.relaxed {
			nativeOnly := q.blocks == 0 && compact
			q.relaxed = true
			q.mu.Unlock()
			if w, ok := q.window.(interface{ RestoreByteWindow(func() bool) }); ok && nativeOnly && q.raw != nil {
				sensor := &pressureProbe{conn: q.raw, low: -1}
				w.RestoreByteWindow(sensor.room)
			} else {
				q.window.SetPacketWindow(0)
			}
			q.mu.Lock()
			continue
		}
		q.mu.Unlock()
		select {
		case acquire <- struct{}{}:
			reserved = true
		case <-q.space:
		case <-q.done:
		}
		q.mu.Lock()
	}
	q.pending++
	// Measure input independently of the consumer. Polling queue length
	// alone mistakes short gaps between incoming bursts for a drained link.
	q.arrivals++
	if q.arrivals%samplePackets == 0 {
		now := time.Now()
		if now.Sub(q.lastBatch) < samplePeriod {
			q.busyUntil = now.Add(2 * samplePeriod)
		}
		q.lastBatch = now
	}
	resume := q.resume
	q.mu.Unlock()
	signal(q.ready)
	return !resume
}

func (q *queue) pop() (buf.MultiBuffer, error, bool) {
	for {
		q.mu.Lock()
		var mb buf.MultiBuffer
		var resume bool
		q.waiting = false
		switch {
		case q.closed:
			q.mu.Unlock()
			return nil, io.ErrClosedPipe, false
		case q.first != nil:
			mb, resume = q.first, q.resume
			q.first, q.resume = nil, false
			signal(q.space)
		case q.head != nil:
			mb = q.head.get()
			if q.head.start == q.head.n {
				q.head = q.head.next
				if q.head == nil {
					q.tail = nil
				}
				q.blocks--
				<-q.credits
				signal(q.space)
			}
		case q.err != nil:
			err := q.err
			q.mu.Unlock()
			return nil, err, false
		default:
			q.waiting = true
			q.mu.Unlock()
			select {
			case <-q.ready:
			case <-q.done:
			}
			continue
		}
		q.pending--
		q.mu.Unlock()
		return mb, nil, resume
	}
}

func (q *queue) stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	close(q.done)
	buf.ReleaseMulti(q.first)
	q.first = nil
	q.head, q.tail = nil, nil
	q.pending = 0
	for q.blocks > 0 {
		<-q.credits
		q.blocks--
	}
}
