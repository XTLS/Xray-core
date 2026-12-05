package splithttp

import (
	"io"
	"runtime/debug"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
)

// Allow one pooled buffer per queue so a stalled upload cannot block
// unrelated streams. Share a quarter of the Go memory limit for additional
// buffers in queued and outgoing batches, leaving room for in-flight requests and the rest of Xray.
// Without a memory limit the configured POST size is the effective bound.
var uploads = uploadBudget{bytes: debug.SetMemoryLimit(-1) / 4}

type uploadBudget struct {
	bytes int64
	used  atomic.Int64
}

type packetWriter struct {
	writeMu sync.Mutex // Keep concurrent writes ordered across waits.
	changed *sync.Cond
	budget  *uploadBudget
	maxPost int
	data    buf.MultiBuffer
	size    int
	sending int64
	closed  bool
}

func (b *uploadBudget) newQueue(maxPost int32) *packetWriter {
	return &packetWriter{changed: sync.NewCond(new(sync.Mutex)), budget: b, maxPost: int(maxPost)}
}

func (q *packetWriter) Write(p []byte) (int, error) {
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	q.changed.L.Lock()
	defer q.changed.L.Unlock()
	written := 0
	for len(p) > 0 {
		if q.closed {
			return written, io.ErrClosedPipe
		}
		limit := int(min(int64(len(q.data))*buf.Size, int64(q.maxPost)))
		if q.size == limit {
			if q.size == q.maxPost || (q.size > 0 && !q.budget.reserve()) {
				q.changed.Wait()
				continue
			}
			limit += min(buf.Size, q.maxPost-limit)
		}
		n := min(len(p), limit-q.size)
		q.data = buf.MergeBytes(q.data, p[:n])
		q.size += n
		written += n
		p = p[n:]
		if q.size == n {
			q.changed.Signal()
		}
	}
	return written, nil
}

func (q *packetWriter) ReadMultiBuffer() (buf.MultiBuffer, error) {
	q.changed.L.Lock()
	defer q.changed.L.Unlock()
	// The direct uploader waits for WroteRequest before reading again.
	// Keep the previous batch charged while the transport is writing it.
	q.releaseBatch()
	for q.size == 0 && !q.closed {
		q.changed.Wait()
	}
	if q.size == 0 {
		return nil, io.EOF
	}
	data := q.data
	q.sending = int64(len(data) - 1)
	q.data = nil
	q.size = 0
	q.changed.Broadcast()
	return data, nil
}

func (q *packetWriter) Close() error {
	q.changed.L.Lock()
	defer q.changed.L.Unlock()
	q.closed = true
	q.changed.Broadcast()
	return nil
}

func (q *packetWriter) Interrupt() {
	q.changed.L.Lock()
	defer q.changed.L.Unlock()
	q.closed = true
	q.sending += int64(max(0, len(q.data)-1))
	q.releaseBatch()
	q.data = buf.ReleaseMulti(q.data)
	q.size = 0
	q.changed.Broadcast()
}

func (q *packetWriter) releaseBatch() {
	if q.sending > 0 {
		q.budget.used.Add(-q.sending)
		q.sending = 0
	}
}

func (b *uploadBudget) reserve() bool {
	for {
		used := b.used.Load()
		if used >= b.bytes/buf.Size {
			return false
		}
		if b.used.CompareAndSwap(used, used+1) {
			return true
		}
	}
}
