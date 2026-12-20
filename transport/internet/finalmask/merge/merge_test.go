package merge

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type recordingConn struct {
	mu            sync.Mutex
	writes        [][]byte
	writeErr      error
	shortWrite    int
	closeErr      error
	closed        bool
	writeDeadline time.Time
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	n := len(p)
	if c.shortWrite > 0 && n > c.shortWrite {
		n = c.shortWrite
	}
	if n > 0 {
		c.writes = append(c.writes, append([]byte(nil), p[:n]...))
	}
	return n, nil
}

func (c *recordingConn) Read([]byte) (int, error) { return 0, io.EOF }

func (c *recordingConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.closeErr
}

func (c *recordingConn) LocalAddr() net.Addr  { return nil }
func (c *recordingConn) RemoteAddr() net.Addr { return nil }

func (c *recordingConn) SetDeadline(time.Time) error     { return nil }
func (c *recordingConn) SetReadDeadline(time.Time) error { return nil }
func (c *recordingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = t
	return nil
}

func (c *recordingConn) writeStrings() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.writes))
	for i, w := range c.writes {
		out[i] = string(w)
	}
	return out
}

func (c *recordingConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *recordingConn) deadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeDeadline
}

type blockingConn struct {
	recordingConn
	started      chan struct{}
	deadlineCh   chan struct{}
	startOnce    sync.Once
	deadlineOnce sync.Once
}

func (c *blockingConn) Write([]byte) (int, error) {
	c.startOnce.Do(func() { close(c.started) })
	<-c.deadlineCh
	return 0, os.ErrDeadlineExceeded
}

func (c *blockingConn) SetWriteDeadline(t time.Time) error {
	if err := c.recordingConn.SetWriteDeadline(t); err != nil {
		return err
	}
	c.deadlineOnce.Do(func() { close(c.deadlineCh) })
	return nil
}

type syscallConn struct {
	recordingConn
}

func (c *syscallConn) SyscallConn() (syscall.RawConn, error) { return nil, nil }

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition was not met before timeout")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestConfigWrapConnClient(t *testing.T) {
	base := &recordingConn{}
	wrapped, err := (&Config{}).WrapConnClient(context.Background(), base, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := wrapped.(*mergeConn)
	if !ok {
		t.Fatalf("unexpected wrapped type %T", wrapped)
	}
	if c.delay != 30*time.Millisecond || c.maxBytes != 16384 || !c.unlimited {
		t.Fatalf("unexpected defaults: delay=%v maxBytes=%d unlimited=%v", c.delay, c.maxBytes, c.unlimited)
	}

	if got, err := (&Config{}).WrapConnServer(context.Background(), base); err != nil || got != base {
		t.Fatalf("server wrap changed conn: got=%v err=%v", got, err)
	}

	wrapped, err = (&Config{Times: 3, DelayMs: 5, MaxBytes: 128}).WrapConnClient(context.Background(), base, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c = wrapped.(*mergeConn)
	if c.delay != 5*time.Millisecond || c.maxBytes != 128 || c.unlimited || c.remaining != 3 {
		t.Fatalf("unexpected configured values: delay=%v maxBytes=%d unlimited=%v remaining=%d", c.delay, c.maxBytes, c.unlimited, c.remaining)
	}

	wrapped, err = (&Config{Times: -1, DelayMs: -1, MaxBytes: -1}).WrapConnClient(context.Background(), base, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c = wrapped.(*mergeConn)
	if c.delay != 30*time.Millisecond || c.maxBytes != 16384 || !c.unlimited {
		t.Fatalf("negative values did not use defaults: delay=%v maxBytes=%d unlimited=%v", c.delay, c.maxBytes, c.unlimited)
	}
}

func TestMergeConnCoalescesOnIdle(t *testing.T) {
	fake := &recordingConn{}
	conn := newMergeConn(fake, 0, 1024, 20*time.Millisecond)
	t.Cleanup(func() { _ = conn.Close() })

	if n, err := conn.Write([]byte("hello")); n != 5 || err != nil {
		t.Fatalf("Write(hello) = (%d, %v)", n, err)
	}
	if got := fake.writeStrings(); len(got) != 0 {
		t.Fatalf("data flushed before idle delay: %q", got)
	}
	if n, err := conn.Write([]byte(" world")); n != 6 || err != nil {
		t.Fatalf("Write( world) = (%d, %v)", n, err)
	}
	if got := fake.writeStrings(); len(got) != 0 {
		t.Fatalf("data flushed before idle delay: %q", got)
	}

	waitFor(t, time.Second, func() bool { return len(fake.writeStrings()) == 1 })
	if got := fake.writeStrings(); got[0] != "hello world" {
		t.Fatalf("coalesced write = %q", got[0])
	}
	time.Sleep(40 * time.Millisecond)
	if got := fake.writeStrings(); len(got) != 1 {
		t.Fatalf("unexpected extra writes: %q", got)
	}
}

func TestMergeConnIdleTimerResetsOnWrite(t *testing.T) {
	fake := &recordingConn{}
	conn := newMergeConn(fake, 0, 1024, 300*time.Millisecond)
	t.Cleanup(func() { _ = conn.Close() })

	if _, err := conn.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := conn.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if got := fake.writeStrings(); len(got) != 0 {
		t.Fatalf("write flushed before the reset idle delay: %q", got)
	}

	waitFor(t, time.Second, func() bool { return len(fake.writeStrings()) == 1 })
	if got := fake.writeStrings(); got[0] != "ab" {
		t.Fatalf("coalesced write = %q", got[0])
	}
}

func TestMergeConnFlushesAtMaxBytes(t *testing.T) {
	fake := &recordingConn{}
	conn := newMergeConn(fake, 0, 5, time.Hour)

	if n, err := conn.Write([]byte("abc")); n != 3 || err != nil {
		t.Fatalf("Write(abc) = (%d, %v)", n, err)
	}
	if got := fake.writeStrings(); len(got) != 0 {
		t.Fatalf("data flushed before maxBytes: %q", got)
	}
	if n, err := conn.Write([]byte("de")); n != 2 || err != nil {
		t.Fatalf("Write(de) = (%d, %v)", n, err)
	}
	if got := fake.writeStrings(); len(got) != 1 || got[0] != "abcde" {
		t.Fatalf("writes after maxBytes = %q", got)
	}
	if _, err := conn.Write([]byte("f")); err != nil {
		t.Fatal(err)
	}
	if got := fake.writeStrings(); len(got) != 1 {
		t.Fatalf("data flushed before Close: %q", got)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if got := fake.writeStrings(); len(got) != 2 || got[1] != "f" {
		t.Fatalf("writes after Close = %q", got)
	}
}

func TestMergeConnTimesBudget(t *testing.T) {
	fake := &recordingConn{}
	conn := newMergeConn(fake, 2, 2, time.Hour)
	t.Cleanup(func() { _ = conn.Close() })

	for _, p := range []string{"ab", "c", "d", "e", "fg"} {
		if _, err := conn.Write([]byte(p)); err != nil {
			t.Fatalf("Write(%q) = %v", p, err)
		}
	}
	want := []string{"ab", "cd", "e", "fg"}
	got := fake.writeStrings()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("writes = %q, want %q", got, want)
	}
}

func TestMergeConnUnlimitedTimes(t *testing.T) {
	fake := &recordingConn{}
	conn := newMergeConn(fake, 0, 2, time.Hour)
	t.Cleanup(func() { _ = conn.Close() })

	for _, p := range []string{"ab", "c", "d"} {
		if _, err := conn.Write([]byte(p)); err != nil {
			t.Fatalf("Write(%q) = %v", p, err)
		}
	}
	want := []string{"ab", "cd"}
	got := fake.writeStrings()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("writes = %q, want %q", got, want)
	}
}

func TestMergeConnZeroLengthWriteDoesNotArmTimer(t *testing.T) {
	fake := &recordingConn{}
	conn := newMergeConn(fake, 1, 1024, time.Hour)
	c := conn.(*mergeConn)
	if n, err := conn.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = (%d, %v)", n, err)
	}
	c.mu.Lock()
	timer := c.timer
	c.mu.Unlock()
	if timer != nil {
		t.Fatal("zero-length write armed the idle timer")
	}
	if got := fake.writeStrings(); len(got) != 0 {
		t.Fatalf("zero-length write produced writes: %q", got)
	}
}

func TestMergeConnReadUntouched(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	conn := newMergeConn(clientRaw, 0, 1024, time.Hour)
	defer conn.Close()
	defer serverRaw.Close()

	go func() { _, _ = serverRaw.Write([]byte("pong")) }()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "pong" {
		t.Fatalf("read = %q", buf)
	}
}

func TestMergeConnCloseFlushesBuffer(t *testing.T) {
	fake := &recordingConn{}
	conn := newMergeConn(fake, 0, 1024, time.Hour)

	if _, err := conn.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	if got := fake.writeStrings(); len(got) != 0 {
		t.Fatalf("data flushed before Close: %q", got)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if got := fake.writeStrings(); len(got) != 1 || got[0] != "tail" {
		t.Fatalf("writes after Close = %q", got)
	}
	if !fake.isClosed() {
		t.Fatal("underlying conn was not closed")
	}
	if fake.deadline().IsZero() {
		t.Fatal("Close did not set a write deadline")
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close = %v, want net.ErrClosed", err)
	}
}

func TestMergeConnCloseReturnsFlushError(t *testing.T) {
	errWrite := errors.New("write failed")
	fake := &recordingConn{writeErr: errWrite}
	conn := newMergeConn(fake, 0, 1024, time.Hour)

	if _, err := conn.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); !errors.Is(err, errWrite) {
		t.Fatalf("Close = %v, want %v", err, errWrite)
	}
	if !fake.isClosed() {
		t.Fatal("underlying conn was not closed after a flush error")
	}
}

func TestMergeConnSynchronousWriteError(t *testing.T) {
	errWrite := errors.New("write failed")
	fake := &recordingConn{writeErr: errWrite}
	conn := newMergeConn(fake, 0, 3, time.Hour)
	t.Cleanup(func() { _ = conn.Close() })

	if n, err := conn.Write([]byte("abc")); n != 0 || !errors.Is(err, errWrite) {
		t.Fatalf("Write(abc) = (%d, %v), want (0, %v)", n, err, errWrite)
	}
	if n, err := conn.Write([]byte("d")); n != 0 || !errors.Is(err, errWrite) {
		t.Fatalf("Write after failure = (%d, %v), want (0, %v)", n, err, errWrite)
	}
}

func TestMergeConnAsyncWriteError(t *testing.T) {
	errWrite := errors.New("write failed")
	fake := &recordingConn{writeErr: errWrite}
	conn := newMergeConn(fake, 0, 1024, 10*time.Millisecond)
	t.Cleanup(func() { _ = conn.Close() })

	if _, err := conn.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, func() bool {
		c := conn.(*mergeConn)
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.err != nil
	})
	if n, err := conn.Write([]byte("b")); n != 0 || !errors.Is(err, errWrite) {
		t.Fatalf("Write after async failure = (%d, %v), want (0, %v)", n, err, errWrite)
	}
}

func TestMergeConnShortWrite(t *testing.T) {
	fake := &recordingConn{shortWrite: 1}
	conn := newMergeConn(fake, 0, 3, time.Hour)
	t.Cleanup(func() { _ = conn.Close() })

	if n, err := conn.Write([]byte("abc")); n != 3 || err != nil {
		t.Fatalf("Write(abc) = (%d, %v)", n, err)
	}
	got := fake.writeStrings()
	if strings.Join(got, "") != "abc" || len(got) != 3 {
		t.Fatalf("writes = %q, want three single-byte writes", got)
	}
}

func TestMergeConnPassThroughShortWrite(t *testing.T) {
	fake := &recordingConn{shortWrite: 1}
	conn := newMergeConn(fake, 1, 1, time.Hour)
	t.Cleanup(func() { _ = conn.Close() })

	if _, err := conn.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	n, err := conn.Write([]byte("bc"))
	if n != 1 || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("pass-through Write = (%d, %v), want (1, %v)", n, err, io.ErrShortWrite)
	}
	if _, err := conn.Write([]byte("d")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Write after short write = %v, want %v", err, io.ErrShortWrite)
	}
}

func TestMergeConnCloseCutsStuckWrite(t *testing.T) {
	fake := &blockingConn{
		started:    make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
	conn := newMergeConn(fake, 1, 1, time.Hour)

	writeDone := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("x"))
		writeDone <- err
	}()
	select {
	case <-fake.started:
	case <-time.After(time.Second):
		t.Fatal("write did not start")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- conn.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close blocked behind a stuck write")
	}

	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected stuck write to fail")
		}
	case <-time.After(time.Second):
		t.Fatal("stuck write did not return")
	}
	if !fake.isClosed() {
		t.Fatal("underlying conn was not closed")
	}
}

func TestMergeConnSyscallConn(t *testing.T) {
	plain := newMergeConn(&recordingConn{}, 0, 1024, time.Hour)
	if _, err := plain.(*mergeConn).SyscallConn(); err == nil {
		t.Fatal("expected error for non-syscall conn")
	}
	delegated := newMergeConn(&syscallConn{}, 0, 1024, time.Hour)
	if rc, err := delegated.(*mergeConn).SyscallConn(); err != nil || rc != nil {
		t.Fatalf("SyscallConn = (%v, %v), want (nil, nil)", rc, err)
	}
}
