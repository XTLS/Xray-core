package usersession

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestUserSessionsIsolation(t *testing.T) {
	var registry UserSessions
	defer registry.Close()
	var alice, bob atomic.Int32
	done, err := registry.Track("Alice", func() error { alice.Add(1); return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	doneBob, err := registry.Track("bob", func() error { bob.Add(1); return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer doneBob()
	n, err := registry.Block("alice", time.Now().Add(time.Minute))
	if err != nil || n != 1 || alice.Load() != 1 || bob.Load() != 0 {
		t.Fatalf("block: n=%d err=%v alice=%d bob=%d", n, err, alice.Load(), bob.Load())
	}
	if _, err := registry.Track("ALICE", func() error { return nil }); !errors.Is(err, ErrUserBlocked) {
		t.Fatalf("admission: %v", err)
	}
	// Retrying a block does not double-close a still-unwinding stream.
	registry.Block("alice", time.Now().Add(time.Minute))
	if alice.Load() != 1 {
		t.Fatal("session closed more than once")
	}
	registry.Unblock("alice")
	cleanup, err := registry.Track("alice", func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	if bob.Load() != 0 {
		t.Fatal("neighbour affected")
	}
}

func TestUserSessionsConcurrentAdmission(t *testing.T) {
	var registry UserSessions
	defer registry.Close()
	const count = 500
	var admitted, revoked atomic.Int32
	var group sync.WaitGroup
	begin := make(chan struct{})
	unwind := make(chan struct{})
	registered := make(chan struct{}, count)
	for i := 0; i < count; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-begin
			cleanup, err := registry.Track("user", func() error { revoked.Add(1); return nil })
			if err == nil {
				admitted.Add(1)
				registered <- struct{}{}
				<-unwind
				cleanup()
			} else {
				if !errors.Is(err, ErrUserBlocked) {
					t.Error(err)
				}
				registered <- struct{}{}
			}
		}()
	}
	close(begin)
	if _, err := registry.Block("user", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < count; i++ {
		<-registered
	}
	if admitted.Load() != revoked.Load() {
		t.Fatalf("admitted %d but revoked %d", admitted.Load(), revoked.Load())
	}
	close(unwind)
	group.Wait()
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if len(registry.users) != 0 {
		t.Fatal("completed sessions retained")
	}
}

func TestUserSessionsDeadlineReplacement(t *testing.T) {
	var registry UserSessions
	defer registry.Close()
	if _, err := registry.Block("user", time.Now().Add(20*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Block("user", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	<-time.After(40 * time.Millisecond)
	if _, err := registry.Track("user", func() error { return nil }); !errors.Is(err, ErrUserBlocked) {
		t.Fatalf("old timer cleared replacement: %v", err)
	}
	registry.Unblock("user")
	if _, err := registry.Block("user", time.Now().Add(20*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	<-time.After(40 * time.Millisecond)
	cleanup, err := registry.Track("user", func() error { return nil })
	if err != nil {
		t.Fatal("deadline did not expire", err)
	}
	cleanup()
}

func TestUserSessionsCloseFailureKeepsBlock(t *testing.T) {
	var registry UserSessions
	defer registry.Close()
	failure := errors.New("close failed")
	cleanup, err := registry.Track("user", func() error { return failure })
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := registry.Block("user", time.Now().Add(time.Minute)); !errors.Is(err, failure) {
		t.Fatal("close failure hidden", err)
	}
	if _, err := registry.Track("user", func() error { return nil }); !errors.Is(err, ErrUserBlocked) {
		t.Fatal("failure removed admission block", err)
	}
}

func TestUserSessionsCallbackMayUnregister(t *testing.T) {
	var registry UserSessions
	var cleanup func()
	cleanup, _ = registry.Track("user", func() error { cleanup(); return nil })
	finished := make(chan struct{})
	go func() {
		registry.Block("user", time.Now().Add(time.Minute))
		registry.Close()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("callback deadlocked with registry")
	}
}

func TestUserSessionsConnectionCancellation(t *testing.T) {
	var registry UserSessions
	defer registry.Close()
	server, client := net.Pipe()
	defer client.Close()
	ctx, cleanup, err := registry.TrackConnection(context.Background(), "user", server)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	readEnded := make(chan error, 1)
	go func() { _, err := server.Read(make([]byte, 1)); readEnded <- err }()
	if _, err := registry.Block("user", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readEnded:
		if err == nil {
			t.Fatal("read survived revocation")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked read was not interrupted")
	}
	if ctx.Err() == nil {
		t.Fatal("context not cancelled")
	}
}

func TestUserSessionsValidationAndCoreIsolation(t *testing.T) {
	var first, second UserSessions
	defer first.Close()
	defer second.Close()
	for _, deadline := range []time.Time{time.Time{}, time.Now().Add(-time.Second), time.Now().Add(25 * time.Hour)} {
		if _, err := first.Block("user", deadline); err == nil {
			t.Fatal("invalid deadline accepted")
		}
	}
	if _, err := first.Block("", time.Now().Add(time.Minute)); err == nil {
		t.Fatal("empty identity accepted")
	}
	first.Block("user", time.Now().Add(time.Minute))
	cleanup, err := second.Track("user", func() error { return nil })
	if err != nil {
		t.Fatal("another core affected", err)
	}
	cleanup()
	first.Close()
	if _, err := first.Track("other", func() error { return nil }); err == nil {
		t.Fatal("closed core accepted stream")
	}
}
