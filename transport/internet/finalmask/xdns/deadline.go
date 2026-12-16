package xdns

import (
	"io"
	"os"
	"sync"
	"time"
)

// QUIC uses SetReadDeadline to wake ReadFrom during Transport.Close.
// XDNS reads decoded packets from a queue, independently of the UDP socket.
type readDeadline struct {
	mu      sync.Mutex
	timer   *time.Timer
	expired chan struct{}
	closed  bool
}

func (d *readDeadline) set(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return io.ErrClosedPipe
	}

	// Keep pending readers on the same channel until it actually expires.
	if d.timer != nil {
		if !d.timer.Stop() {
			<-d.expired // Wait for the callback to finish closing the channel.
		}
		d.timer = nil
	}
	select {
	case <-d.expired:
		d.expired = nil
	default:
	}
	if t.IsZero() {
		return nil
	}
	if d.expired == nil {
		d.expired = make(chan struct{})
	}
	expired := d.expired
	if delay := time.Until(t); delay > 0 {
		d.timer = time.AfterFunc(delay, func() { close(expired) })
	} else {
		close(expired)
	}
	return nil
}

func (d *readDeadline) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
}

func (d *readDeadline) read(data <-chan packet, done <-chan struct{}) (packet, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return packet{}, io.ErrClosedPipe
	}
	if d.expired == nil {
		d.expired = make(chan struct{})
	}
	expired := d.expired
	d.mu.Unlock()

	// An expired deadline must take precedence over a queued packet.
	select {
	case <-expired:
		return packet{}, os.ErrDeadlineExceeded
	default:
	}
	select {
	case <-done:
		return packet{}, io.ErrClosedPipe
	case <-expired:
		return packet{}, os.ErrDeadlineExceeded
	case pkt, ok := <-data:
		if !ok {
			return packet{}, io.ErrClosedPipe
		}
		return pkt, nil
	}
}
