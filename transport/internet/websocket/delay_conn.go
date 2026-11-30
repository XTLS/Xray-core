package websocket

import (
	"bytes"
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

type delayDialConn struct {
	ctx        context.Context
	cancel     context.CancelFunc
	dial       func(context.Context, []byte) (net.Conn, error)
	earlyLimit int
	ready      chan struct{}

	mu         sync.Mutex
	conn       net.Conn
	started    bool
	closed     bool
	dialErr    error
	readUntil  time.Time
	writeUntil time.Time
	changed    chan struct{}

	readMu  sync.Mutex
	writeMu sync.Mutex
}

func newDelayDialConn(ctx context.Context, earlyLimit int, dial func(context.Context, []byte) (net.Conn, error)) *delayDialConn {
	ctx, cancel := context.WithCancel(ctx)
	return &delayDialConn{
		ctx: ctx, cancel: cancel, dial: dial, earlyLimit: earlyLimit,
		ready: make(chan struct{}), changed: make(chan struct{}),
	}
}

func (d *delayDialConn) LocalAddr() net.Addr {
	d.mu.Lock()
	conn := d.conn
	d.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.LocalAddr()
}

func (d *delayDialConn) RemoteAddr() net.Addr {
	d.mu.Lock()
	conn := d.conn
	d.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.RemoteAddr()
}

func (d *delayDialConn) Write(b []byte) (int, error) {
	// Keep the first payload ahead of subsequent writes, including when it
	// exceeds the early data limit and must be sent as a regular frame.
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	d.mu.Lock()
	first := !d.started && !d.closed && d.ctx.Err() == nil
	if first {
		if deadlineExpired(d.writeUntil) {
			d.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		d.started = true
		var early []byte
		if len(b) <= d.earlyLimit {
			// The dial may finish after Write has returned on cancellation.
			early = bytes.Clone(b)
		}
		go d.finishDial(early)
	}
	d.mu.Unlock()

	conn, err := d.wait(true)
	if err != nil {
		return 0, err
	}
	if first && b != nil && len(b) <= d.earlyLimit {
		return len(b), nil
	}
	return conn.Write(b)
}

func (d *delayDialConn) Read(b []byte) (int, error) {
	conn, err := d.wait(false)
	if err != nil {
		return 0, err
	}
	d.readMu.Lock()
	defer d.readMu.Unlock()
	return conn.Read(b)
}

func (d *delayDialConn) finishDial(early []byte) {
	defer close(d.ready)
	conn, err := d.dial(d.ctx, early)
	d.mu.Lock()
	if !d.closed && d.ctx.Err() == nil {
		if err == nil && deadlineExpired(d.writeUntil) {
			err = os.ErrDeadlineExceeded
		}
		if err == nil && !d.readUntil.IsZero() {
			err = conn.SetReadDeadline(d.readUntil)
		}
		if err == nil && !d.writeUntil.IsZero() {
			err = conn.SetWriteDeadline(d.writeUntil)
		}
		if err == nil {
			d.conn = conn
			conn = nil
		} else {
			d.dialErr = errors.New("failed to dial WebSocket").Base(err)
			d.cancel()
		}
	}
	d.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
}

func (d *delayDialConn) wait(write bool) (net.Conn, error) {
	for {
		d.mu.Lock()
		switch {
		case d.closed:
			d.mu.Unlock()
			return nil, net.ErrClosed
		case d.dialErr != nil:
			err := d.dialErr
			d.mu.Unlock()
			return nil, err
		case d.conn != nil:
			conn := d.conn
			d.mu.Unlock()
			return conn, nil
		case d.ctx.Err() != nil:
			err := d.ctx.Err()
			d.mu.Unlock()
			return nil, err
		}
		deadline := d.readUntil
		if write {
			deadline = d.writeUntil
		}
		if deadlineExpired(deadline) {
			if write {
				// The first payload may already be in the handshake request.
				d.dialErr = os.ErrDeadlineExceeded
				d.cancel()
			}
			d.mu.Unlock()
			return nil, os.ErrDeadlineExceeded
		}
		changed := d.changed
		d.mu.Unlock()

		var timer *time.Timer
		var expired <-chan time.Time
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			expired = timer.C
		}
		select {
		case <-d.ctx.Done():
		case <-d.ready:
		case <-changed:
		case <-expired:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func deadlineExpired(deadline time.Time) bool {
	return !deadline.IsZero() && !time.Now().Before(deadline)
}

func (d *delayDialConn) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	d.cancel()
	conn := d.conn
	d.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

func (d *delayDialConn) SetDeadline(t time.Time) error {
	return d.setDeadline(t, true, true)
}

func (d *delayDialConn) SetReadDeadline(t time.Time) error {
	return d.setDeadline(t, true, false)
}

func (d *delayDialConn) SetWriteDeadline(t time.Time) error {
	return d.setDeadline(t, false, true)
}

func (d *delayDialConn) setDeadline(t time.Time, read, write bool) error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return net.ErrClosed
	}
	if d.dialErr != nil {
		err := d.dialErr
		d.mu.Unlock()
		return err
	}
	conn := d.conn
	if conn == nil {
		if read {
			d.readUntil = t
		}
		if write {
			d.writeUntil = t
		}
		close(d.changed)
		d.changed = make(chan struct{})
		d.mu.Unlock()
		return nil
	}
	d.mu.Unlock()

	if !write {
		return conn.SetReadDeadline(t)
	}
	if _, websocket := conn.(*connection); websocket {
		// Gorilla treats SetWriteDeadline as a writer operation. Apply the
		// read deadline independently so it can still wake a blocked reader.
		if read {
			if err := conn.SetReadDeadline(t); err != nil {
				return err
			}
		}
		d.writeMu.Lock()
		defer d.writeMu.Unlock()
		return conn.SetWriteDeadline(t)
	}
	if read {
		return conn.SetDeadline(t)
	}
	return conn.SetWriteDeadline(t)
}
