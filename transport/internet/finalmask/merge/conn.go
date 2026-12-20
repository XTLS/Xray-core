package merge

import (
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

const closeWriteTimeout = 30 * time.Millisecond

// mergeConn coalesces client->server writes. While it still has budget, every Write is
// buffered instead of sent; the buffer is flushed as one write when either no new write
// arrives for `delay` (the idle timer resets on each write) or the buffer reaches
// `maxBytes`. Each flush counts; after `times` flushes the conn switches to immediate
// pass-through for the rest of its life. Reads (server->client) are never touched.
//
// A zero or negative `times` means "no limit" (coalesce for the whole connection).
type mergeConn struct {
	net.Conn

	delay     time.Duration
	maxBytes  int
	unlimited bool

	mu        sync.Mutex
	buf       []byte
	remaining int
	epoch     uint64
	timer     *time.Timer
	closed    bool
	err       error
}

func newMergeConn(conn net.Conn, times, maxBytes int, delay time.Duration) net.Conn {
	c := &mergeConn{Conn: conn, delay: delay, maxBytes: maxBytes}
	if times <= 0 {
		c.unlimited = true
	} else {
		c.remaining = times
	}
	return c
}

func (c *mergeConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return 0, net.ErrClosed
	}
	if c.err != nil {
		return 0, c.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Budget spent: send straight through, no buffering, for the rest of the connection.
	if !c.unlimited && c.remaining == 0 {
		n, err := c.Conn.Write(p)
		if err == nil && n < len(p) {
			err = io.ErrShortWrite
		}
		if err != nil {
			c.err = err
		}
		return n, err
	}

	// append copies p, so the caller may reuse its buffer once Write returns.
	c.buf = append(c.buf, p...)
	if len(c.buf) >= c.maxBytes {
		if err := c.flushLocked(); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	c.armTimerLocked()
	return len(p), nil
}

// armTimerLocked (re)starts the idle timer. A fresh epoch makes any already-fired-but-
// still-waiting timer callback a no-op, which sidesteps the time.Timer reset race.
func (c *mergeConn) armTimerLocked() {
	c.epoch++
	ep := c.epoch
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timer = time.AfterFunc(c.delay, func() { c.onTimer(ep) })
}

func (c *mergeConn) onTimer(ep uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.err != nil || ep != c.epoch {
		return
	}
	_ = c.flushLocked()
}

// writeAll writes data in full, handling short writes from the underlying conn.
func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n < 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// flushLocked sends the whole buffer as one write and counts it. Caller holds c.mu.
func (c *mergeConn) flushLocked() error {
	if len(c.buf) == 0 {
		return nil
	}
	c.epoch++ // invalidate any pending timer tied to this buffer
	if c.timer != nil {
		c.timer.Stop()
	}
	data := c.buf
	c.buf = nil
	if err := writeAll(c.Conn, data); err != nil {
		c.err = err
		return err
	}
	if !c.unlimited {
		c.remaining--
	}
	return nil
}

func (c *mergeConn) Close() error {
	// Write, the timer flush and the pass-through path all write under c.mu, so a write stuck on
	// a peer that stopped reading would block Close forever. This deadline cuts such a write after
	// 30 ms; the final flush below takes far less when the peer isn't stalled, even if a lower mask
	// writes it in pieces with short pauses. Close needs its own deadline anyway: crypto/tls sets
	// it to "now" right before closing the conn below it, which would fail that flush.
	_ = c.Conn.SetWriteDeadline(time.Now().Add(closeWriteTimeout))
	c.mu.Lock()
	c.closed = true
	c.epoch++
	if c.timer != nil {
		c.timer.Stop()
	}
	var flushErr error
	if len(c.buf) > 0 && c.err == nil {
		data := c.buf
		c.buf = nil
		if err := writeAll(c.Conn, data); err != nil {
			c.err = err
			flushErr = err
		}
	}
	c.mu.Unlock()
	closeErr := c.Conn.Close()
	if closeErr != nil {
		return closeErr
	}
	return flushErr
}

// SyscallConn keeps the read side's readv fast path working (buf.NewReader checks for it).
// Writes always go through Write above: net.Buffers.WriteTo and splice both need a concrete
// *net.TCPConn, which this wrapper is not, so neither can bypass the coalescing.
func (c *mergeConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.Conn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, errors.New("mergeConn: underlying connection is not a syscall.Conn")
}
