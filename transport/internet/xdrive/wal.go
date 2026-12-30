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
	"github.com/xtls/xray-core/common/signal"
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
	if len(commit) != walCommitBytes || string(commit[:8]) != walCommitMagic ||
		binary.BigEndian.Uint64(commit[8:16]) != uint64(len(data)) {
		return false
	}
	sum := sha256.Sum256(data)
	return bytes.Equal(commit[16:], sum[:])
}

func objectName(prefix string, seq int64, suffix string) string {
	return fmt.Sprintf("%s/%09d%s", prefix, seq, suffix)
}

func parseWALObject(name string) (int64, string) {
	dot := strings.LastIndexByte(name, '.')
	if dot < 0 {
		return 0, ""
	}
	suffix := name[dot:]
	switch suffix {
	case segSuffix, endSuffix, errSuffix, commitSuffix:
	default:
		return 0, ""
	}
	seq, err := strconv.ParseInt(name[:dot], 10, 64)
	if err != nil || seq < 0 {
		return 0, ""
	}
	return seq, suffix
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

	mu       sync.Mutex
	buf      []byte
	seq      int64
	lastSize int
	held     int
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
	if isClosedChan(w.stop) || w.ctx.Err() != nil {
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
		if isClosedChan(w.stop) || w.ctx.Err() != nil {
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
			if !isClosedChan(w.stop) && w.err == nil && len(w.buf) > 0 && w.readyToFlush() {
				w.flushLocked(nil, w.stop, false)
			}
			done := isClosedChan(w.stop) || w.err != nil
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
	return true
}

// Wait for an upload permit outside w.mu so a slow store backs up writes
// without accumulating segments or blocking other state changes.
func (w *walWriter) flushLocked(deadline, closing <-chan struct{}, draining bool) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if isClosedChan(w.stop) && !draining {
		return io.ErrClosedPipe
	}
	if len(w.buf) == 0 {
		return nil
	}
	if w.err != nil {
		return w.err
	}
	if isClosedChan(deadline) || isClosedChan(closing) {
		return errWriteStopped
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
	if isClosedChan(w.stop) && !draining {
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
	w.mu.Lock()
	close(w.stop)
	w.mu.Unlock()
	<-w.flushDone

	w.mu.Lock()
	w.flushLocked(nil, nil, true)
	w.mu.Unlock()
	w.wg.Wait()

	if w.err != nil {
		return w.err
	}
	if err := w.ctx.Err(); err != nil {
		return err
	}
	return w.storage.Put(w.ctx, objectName(w.prefix, w.seq, endSuffix), nil)
}

type walReader struct {
	ctx     context.Context
	storage Storage
	prefix  string
	params
	seq int64

	ch        chan readChunk
	discards  chan string
	wake      *signal.Notifier
	holeSince time.Time

	err  error // Published by closing ch.
	work sync.WaitGroup
}

func newWALReader(ctx context.Context, storage Storage, prefix string, p params, discard bool) *walReader {
	r := &walReader{
		ctx:     ctx,
		storage: storage,
		prefix:  prefix,
		params:  p,
		ch:      make(chan readChunk, p.concurrency),
		wake:    signal.NewNotifier(),
	}
	if discard {
		r.discards = make(chan string, 4*p.concurrency)
		r.work.Go(r.discardLoop)
	}
	r.work.Go(r.run)
	return r
}

func (r *walReader) chunks() <-chan readChunk {
	return r.ch
}

func (r *walReader) Wake() { r.wake.Signal() }

func (r *walReader) wait() {
	r.work.Wait()
}

func (r *walReader) run() {
	defer close(r.ch)

	delay := r.minPollInterval
	active := time.Now()
	for {
		polled := time.Now()
		advanced, eof, err := r.poll()
		if err != nil {
			r.err = err
			return
		}
		if eof {
			return
		}

		if advanced {
			active = time.Now()
		}
		delay = r.nextPollDelay(delay, advanced || time.Since(active) < r.eagerWindow)

		timer := time.NewTimer(delay)
		select {
		case <-r.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-r.wake.Wait():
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

func (r *walReader) poll() (advanced, eof bool, err error) {
	listed, err := r.storage.List(r.ctx, r.prefix)
	if err != nil {
		return false, false, err
	}

	pending := make(map[int64]string, min(len(listed), r.concurrency))
	observedThrough := int64(-1)
	commitRequired := requiresWALCommit(r.storage)
	for _, entry := range listed {
		seq, suffix := parseWALObject(entry.Name)
		if suffix == "" || seq < r.seq || suffix == commitSuffix && !commitRequired {
			continue
		}
		observedThrough = max(observedThrough, seq)
		if suffix == commitSuffix || strings.HasSuffix(pending[seq], errSuffix) {
			continue
		}
		pending[seq] = entry.Name
	}

	for {
		name, ok := pending[r.seq]
		if !ok {
			return advanced, false, r.pendingError(observedThrough >= r.seq)
		}
		if !strings.HasSuffix(name, segSuffix) {
			r.queueDiscard(r.prefix + "/" + name)
			if strings.HasSuffix(name, errSuffix) {
				return advanced, false, errors.New("the peer could not store segment ", r.seq)
			}
			return advanced, true, nil
		}
		batch := []string{name}
		for len(batch) < r.concurrency {
			next := pending[r.seq+int64(len(batch))]
			if !strings.HasSuffix(next, segSuffix) {
				break
			}
			batch = append(batch, next)
		}
		chunks, err := r.fetch(batch)
		if err != nil && err != errNotFound {
			return advanced, false, err
		}

		for i, chunk := range chunks {
			select {
			case r.ch <- readChunk{data: chunk}:
			case <-r.ctx.Done():
				return advanced, true, nil
			}
			seq := r.seq
			r.seq++
			r.holeSince = time.Time{}
			advanced = true
			r.queueDiscard(r.prefix + "/" + batch[i])
			if commitRequired {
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

func (r *walReader) fetchObjects(ctx context.Context, count int, name func(int) string) ([][]byte, error) {
	data := make([][]byte, count)
	failures := make([]error, count)
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			data[i], failures[i] = r.storage.Get(ctx, name(i))
		})
	}
	wg.Wait()
	for i, err := range failures {
		if err == errNotFound {
			data[i] = nil
		} else if err != nil {
			return nil, err
		}
	}
	return data, nil
}

func (r *walReader) fetch(batch []string) ([][]byte, error) {
	chunks, err := r.fetchObjects(r.ctx, len(batch), func(i int) string {
		return r.prefix + "/" + batch[i]
	})
	if err != nil {
		return nil, err
	}
	for _, chunk := range chunks {
		if len(chunk) > maxSegmentBytes {
			return nil, errors.New("segment exceeds the maximum size")
		}
	}
	var commits [][]byte
	if requiresWALCommit(r.storage) {
		ctx := context.WithValue(r.ctx, maxBodyKey{}, int64(walCommitBytes))
		commits, err = r.fetchObjects(ctx, len(batch), func(i int) string {
			return objectName(r.prefix, r.seq+int64(i), commitSuffix) // The batch has no gaps.
		})
		if err != nil {
			return nil, err
		}
	}
	for i, chunk := range chunks {
		if len(chunk) == 0 || commits != nil && !validWALCommit(commits[i], chunk) {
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

func (r *walReader) Err() error {
	if r.err != nil {
		return r.err
	}
	return io.EOF
}
