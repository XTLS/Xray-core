package xdrive

import (
	"cmp"
	"context"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/net"
)

var placeholderAddr = &net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0}

// Conn carries one XDrive session over WAL segments or Drive slots.
type Conn struct {
	ctx     context.Context
	fail    context.CancelCauseFunc // first transport error wins; nil means ordinary cancellation
	writer  connWriter
	reader  chunkReader
	onClose func()

	readMu  sync.Mutex
	readBuf readChunk

	readDeadline  pipeDeadline
	writeDeadline pipeDeadline
	closing       chan struct{}
	progress      atomic.Pointer[time.Time] // Last outbound or graceful drain progress.

	wg        sync.WaitGroup // Drive announcement and incoming workers.
	closeOnce sync.Once
	closeErr  error
	graceful  atomic.Bool // Slot custody joined before lifecycle release.
}

type connWriter interface {
	io.Closer
	// writeUntil reports the accepted byte count if a deadline or close interrupts it.
	writeUntil(p []byte, deadline, closing <-chan struct{}) (int, error)
}

type chunkReader interface {
	// chunks is closed when there are no more, then Err says why
	chunks() <-chan readChunk
	Err() error
	Wake()
	wait()
}

type readChunk struct {
	data []byte
	// Only the last chunk of a Drive frame returns its memory reservation.
	frameBytes, headBytes int64
}

func newWALConn(ctx context.Context, storage Storage, writePrefix, readPrefix string, p params, discard bool, onClose func()) *Conn {
	c := baseConn(ctx, onClose)
	c.writer = newWALWriter(c.ctx, storage, writePrefix, p)
	c.reader = newWALReader(c.ctx, storage, readPrefix, p, discard)
	return c
}

func newSlotConn(ctx context.Context, store *driveStorage, write, read slotTable, p params, first []byte, announce chan<- []byte, onClose func()) *Conn {
	c := baseConn(ctx, onClose)
	w := newSlotWriter(slotDirection{Conn: c, store: store, table: write, params: p}, announce)
	r := newSlotReader(slotDirection{Conn: c, store: store, table: read, params: p}, first, w)
	c.writer, c.reader, w.reader = w, r, r
	go w.run()
	r.wg.Go(r.run)
	r.wg.Go(r.readPeerWatermarks)
	return c
}

func baseConn(ctx context.Context, onClose func()) *Conn {
	ctx, fail := context.WithCancelCause(ctx)
	return &Conn{
		ctx: ctx, fail: fail, onClose: onClose, closing: make(chan struct{}),
		readDeadline: pipeDeadline{cancel: make(chan struct{})}, writeDeadline: pipeDeadline{cancel: make(chan struct{})},
	}
}

func (c *Conn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	deadline := c.readDeadline.wait()
	if isClosedChan(c.closing) {
		return 0, io.ErrClosedPipe
	}
	if isClosedChan(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	if len(b) == 0 {
		return 0, nil
	}
	if len(c.readBuf.data) == 0 {
		select {
		case data, ok := <-c.reader.chunks():
			if !ok {
				return 0, c.reader.Err()
			}
			c.readBuf = data
		case <-c.closing:
			return 0, io.ErrClosedPipe
		case <-deadline:
			return 0, os.ErrDeadlineExceeded
		}
	}
	n := copy(b, c.readBuf.data)
	c.readBuf.data = c.readBuf.data[n:]
	if len(c.readBuf.data) == 0 {
		size, head := c.readBuf.frameBytes, c.readBuf.headBytes
		c.readBuf = readChunk{}
		if size != 0 {
			c.reader.(*slotReader).releaseReadBuffer(size, head)
		}
	}
	return n, nil
}

func (c *Conn) Write(b []byte) (int, error) {
	if isClosedChan(c.closing) {
		return 0, io.ErrClosedPipe
	}
	deadline := c.writeDeadline.wait()
	if isClosedChan(deadline) {
		return 0, os.ErrDeadlineExceeded
	}

	n, err := c.writer.writeUntil(b, deadline, c.closing)
	if err == errWriteStopped {
		select {
		case <-c.closing:
			err = io.ErrClosedPipe
		default:
			err = os.ErrDeadlineExceeded
		}
	}
	if n > 0 {
		c.reader.Wake()
	}
	return n, err
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closing)
		c.readDeadline.stop()
		c.writeDeadline.stop()
		if r, ok := c.reader.(*slotReader); ok {
			c.readMu.Lock()
			c.rejectUnreadSlotsLocked(r)
			c.readMu.Unlock()
		}
		result := make(chan error, 2) // The ordered close and its watchdog can each report once.
		c.markProgress()
		go func() { result <- c.closeOrdered() }()
		for wait := slotStallTimeout; wait > 0; wait = slotStallTimeout - time.Since(*c.progress.Load()) {
			select {
			case c.closeErr = <-result:
				return
			case <-time.After(wait):
			}
		}
		result <- context.DeadlineExceeded
		c.closeErr = <-result // A completion already in the queue wins.
		c.fail(nil)
	})
	return c.closeErr
}

func (c *Conn) closeOrdered() error {
	defer c.onClose()
	err := c.writer.Close()
	if r, slots := c.reader.(*slotReader); slots {
		r.wait() // Join the announcement, incoming data and Watermark GETs.
		c.readMu.Lock()
		c.rejectUnreadSlotsLocked(r)
		c.readBuf = readChunk{}
		for range r.ch {
		}
		c.readMu.Unlock()
		r.readJobs = nil
		// All workers have stopped; return only the charge of abandoned frames.
		if size := r.reservedHeadBytes + r.borrowedSharedBytes; size > 0 {
			r.releaseReadBuffer(size, r.reservedHeadBytes)
		}
		err = context.Cause(c.ctx)
		c.fail(nil)
		<-r.writer.stopped
		terminal := r.terminal.Load()
		c.graceful.Store(err == nil && terminal >= 0 && r.writer.receipts.files[0].committed.firstMissingGeneration > terminal)
		return err
	}
	defer c.reader.wait() // WAL polling stops on cancellation.
	c.fail(nil)
	return err
}

func (c *Conn) rejectUnreadSlotsLocked(r *slotReader) {
	if len(c.readBuf.data) != 0 || len(r.ch) != 0 {
		c.fail(errSlotReadAbandoned)
	}
}

func (c *Conn) Interrupt() {
	c.fail(nil)
	c.Close()
}

func (c *Conn) LocalAddr() net.Addr {
	return placeholderAddr
}

func (c *Conn) RemoteAddr() net.Addr {
	return placeholderAddr
}

func (c *Conn) SetDeadline(t time.Time) error {
	c.readDeadline.set(t)
	c.writeDeadline.set(t)
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.readDeadline.set(t)
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.set(t)
	return nil
}

// pipeDeadline closes a channel when the deadline expires.
// Rearming an unexpired deadline keeps existing waiters on that channel.
type pipeDeadline struct {
	mu      sync.Mutex
	timer   *time.Timer
	cancel  chan struct{}
	stopped bool
}

func (d *pipeDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}

	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // A fired timer must finish closing the old channel before rearm.
	}
	d.timer = nil
	if !t.IsZero() && !t.After(time.Now()) {
		if !isClosedChan(d.cancel) {
			close(d.cancel)
		}
		return
	}
	if isClosedChan(d.cancel) {
		d.cancel = make(chan struct{})
	}
	if !t.IsZero() {
		cancel := d.cancel
		d.timer = time.AfterFunc(time.Until(t), func() { close(cancel) })
	}
}

func (d *pipeDeadline) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.stopped = true
}

func (d *pipeDeadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func sendUntil[T any](ctx context.Context, dst chan<- T, value T, deadline, closing <-chan struct{}) error {
	if ctx.Err() == nil && !isClosedChan(deadline) && !isClosedChan(closing) {
		select {
		case dst <- value:
			return nil
		case <-ctx.Done():
		case <-deadline:
		case <-closing:
		}
	}
	return cmp.Or[error](context.Cause(ctx), errWriteStopped)
}

func (c *Conn) markProgress() {
	if isClosedChan(c.closing) {
		c.progress.Store(new(time.Now()))
	}
}
