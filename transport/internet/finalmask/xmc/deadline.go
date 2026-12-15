package xmc

import (
	"net"
	"sync"
	"time"
)

const handshakeTimeout = 2 * time.Minute

// serverHandshakeTimeout is the window vanilla gives a connection to finish
// logging in: ServerLoginPacketListenerImpl ticks a counter and at 600 ticks
// (30 s) sends multiplayer.disconnect.slow_login and closes. Vanilla also drops
// a connection that never sends a handshake packet after the same 30 s, so the
// whole pre-login phase of the server runs inside this budget. It is shorter
// than the inbound policy's own handshake timeout, which stays in place as an
// upper bound for deployments that configure something even tighter.
const serverHandshakeTimeout = 30 * time.Second

// loginTimeoutWriteWindow is how long the mask keeps the connection writable
// after the login window ran out, so it can send slow_login before closing.
const loginTimeoutWriteWindow = 5 * time.Second

type connectionDeadlines struct {
	mu sync.Mutex
	c  net.Conn

	read      time.Time
	write     time.Time
	handshake time.Time
}

func newConnectionDeadlines(c net.Conn) *connectionDeadlines {
	return &connectionDeadlines{c: c}
}

func (d *connectionDeadlines) beginHandshake(timeout time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.handshake = time.Now().Add(timeout)
	if err := d.applyLocked(); err != nil {
		d.handshake = time.Time{}
		_ = d.applyLocked()
		return err
	}
	return nil
}

// extendHandshake replaces the internal handshake deadline with a fresh one.
// The server uses it when the login finishes: vanilla's 30 s applies to the
// login only, and the startup padding that follows gets the longer budget a
// configured schedule is validated against.
func (d *connectionDeadlines) extendHandshake(timeout time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.handshake = time.Now().Add(timeout)
	return d.applyLocked()
}

// beginClosingWriteWindow drops the handshake deadline, which is what just
// expired, and opens a short write window for the packet that explains the
// close.
func (d *connectionDeadlines) beginClosingWriteWindow(window time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.handshake = time.Time{}
	d.write = time.Now().Add(window)
	return d.applyLocked()
}

func (d *connectionDeadlines) endHandshake() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.handshake = time.Time{}
	return d.applyLocked()
}

func (d *connectionDeadlines) setDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.read = t
	d.write = t
	return d.applyLocked()
}

func (d *connectionDeadlines) setReadDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.read = t
	return d.c.SetReadDeadline(earlierDeadline(d.read, d.handshake))
}

func (d *connectionDeadlines) setWriteDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.write = t
	return d.c.SetWriteDeadline(earlierDeadline(d.write, d.handshake))
}

func (d *connectionDeadlines) applyLocked() error {
	if err := d.c.SetReadDeadline(earlierDeadline(d.read, d.handshake)); err != nil {
		return err
	}
	return d.c.SetWriteDeadline(earlierDeadline(d.write, d.handshake))
}

func earlierDeadline(user, internal time.Time) time.Time {
	if internal.IsZero() {
		return user
	}
	if user.IsZero() || internal.Before(user) {
		return internal
	}
	return user
}
