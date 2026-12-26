package splithttp

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

type observedDoneContext struct {
	context.Context
	observed chan struct{}
	once     sync.Once
}

func newObservedDoneContext(ctx context.Context) *observedDoneContext {
	return &observedDoneContext{
		Context:  ctx,
		observed: make(chan struct{}),
	}
}

func (c *observedDoneContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Done()
}

func TestUploadQueueReservePacketMinimumCapacity(t *testing.T) {
	q := NewUploadQueue(0)
	t.Cleanup(func() { _ = q.Close() })

	if got := cap(q.packetReaders); got != 1 {
		t.Fatalf("packet reservation capacity = %d, want 1", got)
	}
	if err := q.reservePacket(context.Background()); err != nil {
		t.Fatalf("reservePacket() error = %v", err)
	}
	if got := len(q.packetReaders); got != 1 {
		t.Fatalf("reserved packet slots = %d, want 1", got)
	}
	q.releasePacket()
}

func TestUploadQueueReservePacketHandoff(t *testing.T) {
	q := NewUploadQueue(1)
	t.Cleanup(func() { _ = q.Close() })

	if err := q.reservePacket(context.Background()); err != nil {
		t.Fatalf("initial reservePacket() error = %v", err)
	}

	waitCtx := newObservedDoneContext(context.Background())
	waiterResult := make(chan error, 1)
	go func() {
		waiterResult <- q.reservePacket(waitCtx)
	}()
	<-waitCtx.observed

	if got := len(q.packetReaders); got != 1 {
		t.Fatalf("reserved packet slots while full = %d, want 1", got)
	}

	q.releasePacket()
	if err := <-waiterResult; err != nil {
		t.Fatalf("waiting reservePacket() error after release = %v", err)
	}
	if got := len(q.packetReaders); got != 1 {
		t.Fatalf("reserved packet slots after handoff = %d, want 1", got)
	}

	payload := []byte("ordinary packet upload")
	if err := q.push(context.Background(), Packet{Payload: payload, Seq: 0}); err != nil {
		t.Fatalf("push() error after handoff = %v", err)
	}
	buf := make([]byte, len(payload))
	n, err := q.Read(buf)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if n != len(payload) || string(buf[:n]) != string(payload) {
		t.Fatalf("Read() = %q (%d bytes), want %q (%d bytes)", buf[:n], n, payload, len(payload))
	}

	q.releasePacket()
	if got := len(q.packetReaders); got != 0 {
		t.Fatalf("reserved packet slots after release = %d, want 0", got)
	}
}

func TestUploadQueueReservePacketWaiterCancellation(t *testing.T) {
	q := NewUploadQueue(1)
	t.Cleanup(func() { _ = q.Close() })
	if err := q.reservePacket(context.Background()); err != nil {
		t.Fatalf("initial reservePacket() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	waitCtx := newObservedDoneContext(ctx)
	waiterResult := make(chan error, 1)
	go func() {
		waiterResult <- q.reservePacket(waitCtx)
	}()
	<-waitCtx.observed

	cancel()
	if err := <-waiterResult; !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting reservePacket() error after cancellation = %v, want context.Canceled", err)
	}
	if got := len(q.packetReaders); got != 1 {
		t.Fatalf("reserved packet slots after canceled waiter = %d, want 1", got)
	}

	q.releasePacket()
	if err := q.reservePacket(context.Background()); err != nil {
		t.Fatalf("reservePacket() after canceled waiter released capacity = %v", err)
	}
	q.releasePacket()
}

func TestUploadQueueReservePacketWaiterQueueClose(t *testing.T) {
	q := NewUploadQueue(1)
	if err := q.reservePacket(context.Background()); err != nil {
		t.Fatalf("initial reservePacket() error = %v", err)
	}

	waitCtx := newObservedDoneContext(context.Background())
	waiterResult := make(chan error, 1)
	go func() {
		waiterResult <- q.reservePacket(waitCtx)
	}()
	<-waitCtx.observed

	if err := q.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := <-waiterResult; err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("waiting reservePacket() error after queue close = %v, want closed queue error", err)
	}
	if got := len(q.packetReaders); got != 1 {
		t.Fatalf("reserved packet slots after queue close = %d, want 1", got)
	}
	q.releasePacket()
}
