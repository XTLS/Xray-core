package xdrive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

const (
	maxCoalescedTicks = 8

	segSuffix      = ".seg"
	endSuffix      = ".end"
	errSuffix      = ".err"
	commitSuffix   = ".commit"
	walCommitMagic = "XDWALC01"
	walCommitBytes = 8 + 8 + sha256.Size
)

func requiresWALCommit(storage Storage) bool {
	_, ok := storage.(*templateStorage)
	return ok
}

func encodeWALCommit(data []byte) []byte {
	commit := make([]byte, walCommitBytes)
	copy(commit, walCommitMagic)
	binary.BigEndian.PutUint64(commit[8:16], uint64(len(data)))
	sum := sha256.Sum256(data)
	copy(commit[16:], sum[:])
	return commit
}

func validWALCommit(commit, data []byte) bool {
	if len(commit) != walCommitBytes || string(commit[:8]) != walCommitMagic || len(data) == 0 || len(data) > maxSegmentBytes {
		return false
	}
	if binary.BigEndian.Uint64(commit[8:16]) != uint64(len(data)) {
		return false
	}
	sum := sha256.Sum256(data)
	return bytes.Equal(commit[16:], sum[:])
}

func objectName(prefix string, seq int64, suffix string) string {
	return fmt.Sprintf("%s/%09d%s", prefix, seq, suffix)
}

func parseEntry(name string) (int64, bool) {
	dot := strings.LastIndexByte(name, '.')
	if dot < 0 {
		return 0, false
	}
	switch name[dot:] {
	case segSuffix, endSuffix, errSuffix:
	default:
		return 0, false
	}
	seq, err := strconv.ParseInt(name[:dot], 10, 64)
	if err != nil || seq < 0 {
		return 0, false
	}
	return seq, true
}

type walWriter struct {
	ctx     context.Context
	storage Storage
	prefix  string
	params
	sem       chan struct{}
	wg        sync.WaitGroup
	flushDone chan struct{}
	stop      chan struct{}
	failed    chan struct{}
	closeOnce sync.Once
	closeErr  error

	mu       sync.Mutex
	buf      []byte
	seq      int64
	lastSize int
	held     int
	closed   bool
	err      error
}

func newWALWriter(ctx context.Context, storage Storage, prefix string, p params) *walWriter {
	w := &walWriter{
		ctx:       ctx,
		storage:   storage,
		prefix:    prefix,
		params:    p,
		sem:       make(chan struct{}, p.concurrency),
		flushDone: make(chan struct{}),
		stop:      make(chan struct{}),
		failed:    make(chan struct{}),
	}
	go w.flushLoop()
	return w
}

func (w *walWriter) writeUntil(p []byte, deadline, closing <-chan struct{}) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.err != nil {
		return 0, w.err
	}
	if w.closed || w.ctx.Err() != nil {
		return 0, io.ErrClosedPipe
	}
	if isClosedChan(deadline) || isClosedChan(closing) {
		return 0, errWriteStopped
	}

	accepted := 0
	for len(p) > 0 {
		if w.err != nil {
			return accepted, w.err
		}
		if w.closed || w.ctx.Err() != nil {
			return accepted, io.ErrClosedPipe
		}
		if isClosedChan(deadline) || isClosedChan(closing) {
			return accepted, errWriteStopped
		}
		n := min(len(p), w.segmentBytes-len(w.buf))
		w.buf = append(w.buf, p[:n]...)
		accepted += n
		p = p[n:]
		if len(w.buf) == w.segmentBytes {
			if err := w.flushLocked(deadline, closing, false); err != nil {
				return accepted, err
			}
		}
	}
	return accepted, nil
}

func (w *walWriter) flushLoop() {
	defer close(w.flushDone)
	ticker := time.NewTicker(w.flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-w.ctx.Done():
			return
		case <-w.stop:
			return
		case <-ticker.C:
			w.mu.Lock()
			if !w.closed && w.err == nil && len(w.buf) > 0 && w.readyToFlush() {
				w.flushLocked(nil, w.stop, false)
			}
			done := w.closed || w.err != nil
			w.mu.Unlock()
			if done {
				return
			}
		}
	}
}

func (w *walWriter) readyToFlush() bool {
	grew := len(w.buf) > w.lastSize
	w.lastSize = len(w.buf)

	if grew && w.held < maxCoalescedTicks {
		w.held++
		return false
	}
	w.held = 0
	return true
}

// Wait for an upload permit outside w.mu so a slow store backs up writes
// without accumulating segments or blocking other state changes.
func (w *walWriter) flushLocked(deadline, closing <-chan struct{}, draining bool) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if w.closed && !draining {
		return io.ErrClosedPipe
	}
	if len(w.buf) == 0 {
		return nil
	}
	if w.err != nil {
		return w.err
	}
	select {
	case <-deadline:
		return errWriteStopped
	case <-closing:
		return errWriteStopped
	default:
	}
	w.mu.Unlock()
	select {
	case w.sem <- struct{}{}:
	case <-w.failed:
		w.mu.Lock()
		return w.err
	case <-w.ctx.Done():
		w.mu.Lock()
		return w.ctx.Err()
	case <-deadline:
		w.mu.Lock()
		return errWriteStopped
	case <-closing:
		w.mu.Lock()
		return errWriteStopped
	}
	w.mu.Lock()
	if err := w.ctx.Err(); err != nil {
		<-w.sem
		return err
	}
	if w.closed && !draining {
		<-w.sem
		return io.ErrClosedPipe
	}
	if isClosedChan(deadline) || isClosedChan(closing) {
		<-w.sem
		return errWriteStopped
	}
	if w.err != nil || len(w.buf) == 0 {
		<-w.sem
		return w.err
	}

	// writeUntil caps the buffer at one segment. The upload owns its copy.
	chunk := bytes.Clone(w.buf)
	seq := w.seq
	w.seq++
	w.buf = w.buf[:0]
	w.lastSize, w.held = 0, 0

	w.wg.Add(1)
	go w.upload(seq, chunk)
	return nil
}

func (w *walWriter) upload(seq int64, chunk []byte) {
	defer w.wg.Done()
	defer func() { <-w.sem }()
	if w.ctx.Err() != nil {
		return
	}

	err := w.storage.Put(w.ctx, objectName(w.prefix, seq, segSuffix), chunk)
	if err == nil && requiresWALCommit(w.storage) {
		err = w.storage.Put(w.ctx, objectName(w.prefix, seq, commitSuffix), encodeWALCommit(chunk))
	}
	if err != nil && w.ctx.Err() == nil {
		w.mu.Lock()
		if w.err == nil {
			w.err = errors.New("failed to store segment").Base(err)
			close(w.failed)
		}
		w.mu.Unlock()
		w.storage.Put(w.ctx, objectName(w.prefix, seq, errSuffix), nil)
	}
}

func (w *walWriter) Close() error {
	w.closeOnce.Do(func() {
		w.mu.Lock()
		w.closed = true
		close(w.stop)
		w.mu.Unlock()
		<-w.flushDone

		w.mu.Lock()
		w.flushLocked(nil, nil, true)
		w.mu.Unlock()
		w.wg.Wait()

		w.mu.Lock()
		err, seq := w.err, w.seq
		w.mu.Unlock()
		switch {
		case err != nil:
			w.closeErr = err
		case w.ctx.Err() != nil:
			w.closeErr = w.ctx.Err()
		default:
			w.closeErr = w.storage.Put(w.ctx, objectName(w.prefix, seq, endSuffix), nil)
		}
	})
	return w.closeErr
}

type walReader struct {
	ctx     context.Context
	storage Storage
	prefix  string
	params
	seq int64

	ch        chan []byte
	discards  chan string
	wake      chan struct{}
	holeSince time.Time

	errMu sync.Mutex
	err   error
	done  chan struct{}
	work  sync.WaitGroup
}

func newWALReader(ctx context.Context, storage Storage, prefix string, p params, discard bool) *walReader {
	r := &walReader{
		ctx:     ctx,
		storage: storage,
		prefix:  prefix,
		params:  p,
		ch:      make(chan []byte, p.concurrency),
		wake:    make(chan struct{}, 1),
		done:    make(chan struct{}),
	}
	if discard {
		r.discards = make(chan string, 4*p.concurrency)
		r.work.Add(1)
		go func() {
			defer r.work.Done()
			r.discardLoop()
		}()
	}
	go r.run()
	return r
}

func (r *walReader) chunks() <-chan []byte {
	return r.ch
}

func (r *walReader) Wake() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *walReader) wait() {
	<-r.done
	r.work.Wait()
}

func (r *walReader) run() {
	defer close(r.done)
	defer close(r.ch)

	delay := r.minPollInterval
	active := time.Now()
	for {
		polled := time.Now()
		advanced, eof, err := r.poll()
		if err != nil {
			r.setErr(err)
			return
		}
		if eof {
			return
		}

		switch {
		case advanced:
			active = time.Now()
			delay = r.minPollInterval
		case time.Since(active) < r.eagerWindow:
			delay = r.minPollInterval
		default:
			delay = min(2*delay, r.maxPollInterval)
		}

		timer := time.NewTimer(delay)
		select {
		case <-r.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-r.wake:
			timer.Stop()
			active = time.Now()
			delay = r.minPollInterval
			if rest := r.minPollInterval - time.Since(polled); rest > 0 {
				select {
				case <-r.ctx.Done():
					return
				case <-time.After(rest):
				}
			}
		}
	}
}

// %09d is a minimum width. Only a leading zero guarantees that wider
// sequences sort after the lower bound, including across a gap.
func walLowerBound(next int64) string {
	name := objectName("", next, "")[1:]
	if name[0] != '0' {
		return ""
	}
	return name
}

// A backend may omit entries below next, but must still report later
// segments across holes. Only delivery to r.ch advances the cursor.
type walLister interface {
	listWAL(ctx context.Context, prefix string, next int64) ([]Entry, error)
}

func (r *walReader) poll() (advanced, eof bool, err error) {
	var listed []Entry
	if l, ok := r.storage.(walLister); ok {
		listed, err = l.listWAL(r.ctx, r.prefix, r.seq)
	} else {
		listed, err = r.storage.List(r.ctx, r.prefix)
	}
	if err != nil {
		return false, false, err
	}
	if len(listed) == 0 {
		return false, false, r.pendingError(false)
	}

	pending := make(map[int64]Entry, len(listed))
	observedThrough := int64(-1)
	for _, entry := range listed {
		seq, ok := parseEntry(entry.Name)
		if !ok {
			if requiresWALCommit(r.storage) && strings.HasSuffix(entry.Name, commitSuffix) {
				seq, ok = parseEntry(strings.TrimSuffix(entry.Name, commitSuffix) + segSuffix)
				if ok {
					observedThrough = max(observedThrough, seq)
				}
			}
			continue
		}
		observedThrough = max(observedThrough, seq)
		if previous, exists := pending[seq]; exists && strings.HasSuffix(previous.Name, errSuffix) {
			continue
		}
		pending[seq] = entry
	}

	for {
		entry, ok := pending[r.seq]
		if !ok {
			return advanced, false, r.pendingError(observedThrough >= r.seq)
		}
		if strings.HasSuffix(entry.Name, errSuffix) {
			r.queueDiscard(r.prefix + "/" + entry.Name)
			return advanced, false, errors.New("the peer could not store segment ", r.seq)
		}

		batch, done := r.nextBatch(pending)
		if done {
			return advanced, true, nil
		}
		if len(batch) == 0 {
			return advanced, false, nil
		}

		chunks, err := r.fetch(batch)
		if err != nil && (err != errNotFound || len(chunks) == 0) {
			if err == errNotFound {
				return advanced, false, r.pendingError(true)
			}
			return advanced, false, err
		}

		for i, chunk := range chunks {
			select {
			case r.ch <- chunk:
			case <-r.ctx.Done():
				return advanced, true, nil
			}
			seq := r.seq
			r.seq++
			r.holeSince = time.Time{}
			advanced = true
			r.queueDiscard(r.prefix + "/" + batch[i].Name)
			if requiresWALCommit(r.storage) {
				r.queueDiscard(objectName(r.prefix, seq, commitSuffix))
			}
		}
		if err == errNotFound {
			return advanced, false, r.pendingError(true)
		}
	}
}

func (r *walReader) pendingError(observed bool) error {
	if r.holeSince.IsZero() {
		if observed {
			r.holeSince = time.Now()
		}
		return nil
	}
	if time.Since(r.holeSince) >= r.holeTimeout {
		return errors.New("segment ", r.seq, " did not complete before the stream progress timeout")
	}
	return nil
}

func (r *walReader) nextBatch(pending map[int64]Entry) (batch []Entry, done bool) {
	for i := 0; i < r.concurrency; i++ {
		entry, ok := pending[r.seq+int64(i)]
		if !ok {
			break
		}
		if !strings.HasSuffix(entry.Name, segSuffix) {
			if i == 0 && strings.HasSuffix(entry.Name, endSuffix) {
				r.queueDiscard(r.prefix + "/" + entry.Name)
				return nil, true
			}
			break
		}
		batch = append(batch, entry)
	}
	return batch, false
}

func (r *walReader) fetch(batch []Entry) ([][]byte, error) {
	chunks := make([][]byte, len(batch))
	failures := make([]error, len(batch))

	var wg sync.WaitGroup
	for i, entry := range batch {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			chunks[i], failures[i] = r.storage.Get(r.ctx, r.prefix+"/"+name)
		}(i, entry.Name)
	}
	wg.Wait()

	for _, err := range failures {
		if err != nil && err != errNotFound {
			return nil, err
		}
	}
	for _, chunk := range chunks {
		if len(chunk) > maxSegmentBytes {
			return nil, errors.New("segment exceeds the maximum size")
		}
	}
	needCommit := requiresWALCommit(r.storage)
	var commits [][]byte
	var commitFailures []error
	if needCommit {
		commits = make([][]byte, len(batch))
		commitFailures = make([]error, len(batch))
		ctx := context.WithValue(r.ctx, maxBodyKey{}, int64(walCommitBytes))
		for i := range batch {
			wg.Go(func() {
				seq := r.seq + int64(i) // nextBatch starts at r.seq and has no gaps.
				commits[i], commitFailures[i] = r.storage.Get(ctx, objectName(r.prefix, seq, commitSuffix))
			})
		}
		wg.Wait()
		for _, err := range commitFailures {
			if err != nil && err != errNotFound {
				return nil, err
			}
		}
	}
	for i, err := range failures {
		if err != nil || len(chunks[i]) == 0 {
			return chunks[:i], errNotFound
		}
		if needCommit && (commitFailures[i] != nil || !validWALCommit(commits[i], chunks[i])) {
			return chunks[:i], errNotFound
		}
	}
	return chunks, nil
}

func (r *walReader) queueDiscard(name string) {
	// A nil channel leaves downlink segments for the server's idle-session collector.
	select {
	case r.discards <- name:
	default:
	}
}

func (r *walReader) discardLoop() {
	var wg sync.WaitGroup
	defer wg.Wait()

	sem := make(chan struct{}, r.concurrency)
	for {
		select {
		case <-r.ctx.Done():
			return
		case name := <-r.discards:
			select {
			case sem <- struct{}{}:
			case <-r.ctx.Done():
				return
			}
			wg.Add(1)
			go func(name string) {
				defer wg.Done()
				defer func() { <-sem }()
				r.storage.Delete(r.ctx, name)
			}(name)
		}
	}
}

func (r *walReader) setErr(err error) {
	r.errMu.Lock()
	r.err = err
	r.errMu.Unlock()
}

func (r *walReader) Err() error {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	if r.err != nil {
		return r.err
	}
	return io.EOF
}
