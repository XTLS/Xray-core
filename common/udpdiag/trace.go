// Package udpdiag links a Freedom relay to an XUDP handoff without recording peer identifiers.
package udpdiag

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/signal"
)

type (
	key   struct{}
	Trace struct {
		obs    atomic.Pointer[observer]
		last   atomic.Int64
		result atomic.Pointer[string]
	}
)

func WithTrace(ctx context.Context, t *Trace) context.Context {
	return context.WithValue(ctx, key{}, t)
}
func From(ctx context.Context) *Trace { t, _ := ctx.Value(key{}).(*Trace); return t }

var epoch = time.Now()

type activity struct {
	signal.ActivityUpdater
	trace *Trace
}

func (a activity) Update() {
	a.trace.last.Store(int64(time.Since(epoch)))
	a.ActivityUpdater.Update()
}

func (t *Trace) Track(timer signal.ActivityUpdater) signal.ActivityUpdater {
	if t == nil {
		return timer
	}
	return activity{timer, t}
}

// Age measures time since either direction read data, before forwarding.
func (t *Trace) Age() string {
	if t == nil {
		return "unknown"
	}
	n := t.last.Load()
	if n == 0 {
		return "unseen"
	}
	return age(time.Since(epoch) - time.Duration(n))
}

func age(d time.Duration) string {
	switch {
	case d < time.Second:
		return "lt1s"
	case d < 5*time.Second:
		return "1to5s"
	case d < 30*time.Second:
		return "5to30s"
	default:
		return "ge30s"
	}
}

func (t *Trace) Result() string {
	if t == nil {
		return "unknown"
	}
	if r := t.result.Load(); r != nil {
		return *r
	}
	return "unobserved"
}

// End records only the task.Run winner. A secondary shutdown error must not replace it.
func (t *Trace) End(err error, fired, request bool) string {
	r := reason(err, fired, request)
	if t != nil {
		t.result.CompareAndSwap(nil, &r)
	}
	return r
}

func reason(err error, fired, request bool) string {
	switch err {
	case nil:
		return "completed"
	case context.Canceled:
		if fired {
			return "timer"
		}
		return "canceled"
	case context.DeadlineExceeded:
		return "deadline"
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	case errors.Is(err, net.ErrClosed):
		return "socket_closed"
	case errors.Is(err, syscall.EMSGSIZE):
		return "too_large"
	case errors.Is(err, syscall.ENOBUFS):
		return "no_buffers"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "io_timeout"
	}
	inner := errors.Unwrap(err)
	if errors.Is(err, io.ErrClosedPipe) {
		if request {
			return "up_pipe"
		}
		return "down_pipe"
	}
	if request {
		if buf.IsWriteError(inner) {
			return "up_write"
		}
		return "up_read"
	}
	if buf.IsWriteError(inner) {
		return "down_write"
	}
	return "down_read"
}
