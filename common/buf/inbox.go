package buf

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/features/stats"
)

// Inbox retains batches accepted by a real I/O owner while its consumer is
// busy. Close drains accepted bytes, while cancellation discards them.
type Inbox struct {
	ctx     context.Context
	mu      sync.Mutex
	wake    sync.Cond
	pending MultiBuffer
	limit   int32
	err     error

	counted  bool
	counter  stats.Counter
	attempts int64
	nested   []stats.Counter
}

func NewInbox(ctx context.Context, limit int32) *Inbox {
	q := &Inbox{ctx: ctx, limit: limit}
	q.wake.L = &q.mu
	context.AfterFunc(ctx, q.Interrupt)
	return q
}

func (q *Inbox) WriteMultiBuffer(data MultiBuffer) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if size := int64(data.Len()); q.err == nil && q.ctx.Err() == nil && size != 0 {
		if !q.counted {
			q.attempts += size
		} else if q.counter != nil {
			q.counter.Add(size)
		}
		// The current batch may cross the limit. Its successor waits.
		for q.limit >= 0 && q.pending.Len() > q.limit && q.err == nil && q.ctx.Err() == nil {
			q.wake.Wait()
		}
		if q.err == nil && q.ctx.Err() == nil {
			q.pending = append(q.pending, data...)
			q.wake.Broadcast()
			return nil
		}
	}
	ReleaseMulti(data)
	if q.err != nil || q.ctx.Err() != nil {
		return io.ErrClosedPipe
	}
	return nil
}

func (q *Inbox) ReadMultiBuffer() (MultiBuffer, error) {
	return q.read(nil)
}

func (q *Inbox) ReadMultiBufferTimeout(timeout time.Duration) (MultiBuffer, error) {
	expired := false
	timer := time.AfterFunc(timeout, func() {
		q.mu.Lock()
		expired = true
		q.wake.Broadcast()
		q.mu.Unlock()
	})
	defer timer.Stop()
	return q.read(&expired)
}

func (q *Inbox) read(expired *bool) (MultiBuffer, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.pending) == 0 && q.err == nil && q.ctx.Err() == nil && (expired == nil || !*expired) {
		q.wake.Wait()
	}
	if q.ctx.Err() != nil {
		return nil, io.ErrClosedPipe
	}
	if data := q.pending; len(data) != 0 {
		for _, counter := range q.nested {
			counter.Add(int64(data.Len()))
		}
		q.pending = nil
		q.wake.Broadcast()
		return data, nil
	}
	if q.err != nil {
		return nil, q.err
	}
	return nil, ErrReadTimeout
}

func (q *Inbox) SetUplinkCounter(counter stats.Counter) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.counted {
		if counter != nil {
			q.nested = append(q.nested, counter)
		}
		return
	}
	q.counted, q.counter = true, counter
	if counter != nil && q.attempts != 0 {
		counter.Add(q.attempts)
	}
	q.attempts = 0
}

func (q *Inbox) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.err == nil {
		q.err = io.EOF
	}
	q.wake.Broadcast()
	return nil
}

func (q *Inbox) Interrupt() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.err = io.ErrClosedPipe
	q.pending = ReleaseMulti(q.pending)
	q.wake.Broadcast()
}
