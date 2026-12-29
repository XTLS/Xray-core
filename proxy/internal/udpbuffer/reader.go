// Package udpbuffer keeps a UDP socket readable during bounded downlink stalls.
// It does not own the socket, change its deadlines, or change the wire format.
package udpbuffer

import (
	"io"
	"os"
	"runtime"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const (
	// A timer is armed only while the consumer owns the current datagram.
	stall = 2 * time.Millisecond
	// A short pipe keeps the initial unpaced burst small. Keep the much
	// larger backlog in the bounded queue that can smooth its release.
	packetWindow   = 16
	batch          = 24
	batchBytes     = 32 << 10
	drainInterval  = time.Millisecond
	recoveryTarget = 600 * time.Millisecond
)

var enabled = runtime.GOOS == "linux" && os.Getenv("XRAY_UDP_BURST") != "0"

// Wrap is for the single-packet readers of freedom and SOCKS only. The caller
// must call stop when the outbound returns, then close the UDP socket to wake
// an outstanding ReadFrom. Virtual transports keep their original semantics.
func Wrap(conn net.Conn, sink buf.Writer, src buf.Reader) (buf.Reader, func()) {
	if enabled {
		var raw any = stat.TryUnwrapStatsConn(conn)
		if c, ok := raw.(*net.PacketConnWrapper); ok {
			raw = c.PacketConn
		}
		if c, ok := raw.(*net.UDPConn); ok {
			r := newReader(src, stall, process, perFlow)
			r.raw = c
			r.window = setWindow(sink)
			return r, r.stop
		}
	}
	return src, func() {}
}

type reader struct {
	source buf.Reader
	delay  time.Duration
	// Only the consumer touches timer and async.
	timer *time.Timer
	async bool
	drain pacer
	queue
}

func newReader(src buf.Reader, delay time.Duration, credits chan struct{}, limit int) *reader {
	return &reader{source: src, delay: delay, queue: queue{
		credits: credits, limit: limit, ready: make(chan struct{}, 1), space: make(chan struct{}, 1), done: make(chan struct{}),
	}}
}

func (r *reader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	select {
	case <-r.done:
		return nil, io.ErrClosedPipe
	default:
	}
	// The next read means the last write finished. A failed Stop on an
	// armed AfterFunc transfers sole reader ownership to its callback.
	if !r.async && r.timer != nil && !r.timer.Stop() {
		r.async = true
		r.timer = nil
	}
	var mb buf.MultiBuffer
	var err error
	if r.async {
		var resume bool
		mb, err, resume = r.pop()
		if !resume {
			if len(mb) > 0 {
				r.pace(int(mb.Len()))
			}
			return mb, err
		}
		r.async = false
		r.drain = pacer{}
	} else {
		mb, err = r.source.ReadMultiBuffer()
	}
	// We have exclusive read ownership here. The budget can become
	// available during an ordinary socket read after an earlier handback.
	// Never touch the window from this side while the feeder owns it.
	if err == nil && r.relaxed && len(r.credits) < cap(r.credits) {
		r.window.SetPacketWindow(packetWindow)
		r.relaxed = false
	}
	if err != nil {
		r.timer = nil
	} else if r.timer == nil {
		r.timer = time.AfterFunc(r.delay, r.fill)
	} else {
		r.timer.Reset(r.delay)
	}
	return mb, err
}

func (r *reader) fill() {
	select {
	case <-r.done:
		return
	default:
	}
	for {
		mb, err := r.source.ReadMultiBuffer()
		if !mb.IsEmpty() {
			if !r.push(mb, err == nil) {
				return
			}
		} else {
			buf.ReleaseMulti(mb)
		}
		if err != nil {
			r.mu.Lock()
			r.err = err
			r.mu.Unlock()
			signal(r.ready)
			return
		}
		select {
		case <-r.done:
			return
		default:
		}
	}
}

type pacer struct {
	packets, bytes int
	next           time.Time
	interval       time.Duration
}

// Use an absolute schedule. Time already spent sending packets counts
// towards the interval, and a long stop never earns a catch-up burst.
// The target bounds the planned spacing of a fixed backlog, not network
// delivery time. A slow carrier or an ongoing producer can take longer.
func (p *pacer) delay(now time.Time, pending, pages int, busyUntil time.Time) time.Duration {
	if pending <= packetWindow || now.Before(busyUntil) {
		*p = pacer{}
		return 0
	}
	// A new stall can grow the queue before the previous one empties.
	// Do not slow down as the remaining backlog shrinks.
	rounds := max((pending+batch-1)/batch, pages)
	if p.interval == 0 || p.interval*time.Duration(rounds) > recoveryTarget {
		p.interval = min(drainInterval, recoveryTarget/time.Duration(rounds))
	}
	if p.next.IsZero() || now.Sub(p.next) >= drainInterval {
		p.next = now
	}
	wait := p.next.Sub(now)
	p.next = p.next.Add(p.interval)
	return max(0, wait)
}

func (p *pacer) account(size int) bool {
	p.packets++
	p.bytes += size
	if p.packets < batch && p.bytes < batchBytes {
		return false
	}
	p.packets, p.bytes = 0, 0
	return true
}

func (r *reader) pace(size int) {
	if !r.drain.account(size) {
		return
	}
	r.mu.Lock()
	pending, pages, busy := r.pending, r.blocks, r.busyUntil
	r.mu.Unlock()
	if wait := r.drain.delay(time.Now(), pending, pages, busy); wait > 0 {
		time.Sleep(wait)
	}
}

// Keep the large backlog in the bounded queue rather than preloading
// hundreds of packets into an unpaced link. All writes still use the
// original wrappers, including the statistics and address mapping.
type packetSink interface{ SetPacketWindow(int) }

func setWindow(w buf.Writer) packetSink {
	for depth := 0; depth < 4; depth++ {
		switch v := w.(type) {
		case packetSink:
			v.SetPacketWindow(packetWindow)
			return v
		case *buf.SizeStatWriter:
			w = v.Writer
		case *buf.EndpointOverrideWriter:
			w = v.Writer
		case interface{ UnwrapWriter() buf.Writer }:
			w = v.UnwrapWriter()
		default:
			return nil
		}
	}
	return nil
}
