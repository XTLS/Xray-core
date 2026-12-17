package account

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
)

func testGrant(email, auth string) *protocol.MemoryUser {
	return &protocol.MemoryUser{Email: email, Account: &MemoryAccount{Auth: auth}}
}

func TestHysteriaSessionGeneration(t *testing.T) {
	v := NewValidator()
	u := testGrant("target", "81000000-0000-4000-8000-000000000001")
	b := testGrant("sibling", "control")
	if u.Account.(*MemoryAccount).IsCurrent() {
		t.Fatal("unregistered account")
	}
	for _, user := range []*protocol.MemoryUser{u, b} {
		if err := v.Add(user); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.Add(testGrant("target", "different")); err == nil {
		t.Fatal("ambiguous email")
	}
	if err := v.Add(testGrant("different", "81000000-0000-5000-8000-000000000001")); err == nil {
		t.Fatal("ambiguous routed id")
	}
	if user, release := v.Attach("bad", func() {}); user != nil || release != nil {
		t.Fatal("unregistered session")
	}
	var closed atomic.Int32
	var release func()
	old, release := v.Attach("81000000-0000-5000-8000-000000000001", func() { closed.Add(1); release() })
	if old == nil || old == v.GetByEmail("target") || !old.Account.(*MemoryAccount).IsCurrent() {
		t.Fatal("route copy")
	}
	_, discard := v.Attach("81000000-0000-4000-8000-000000000001", func() { t.Error("closing detached session") })
	discard()
	current, other := v.Attach("control", func() { t.Error("sibling closed") })
	defer other()
	if err := v.DelByEmail("target"); err != nil {
		t.Fatal(err)
	}
	if old.Account.(*MemoryAccount).IsCurrent() || !current.Account.(*MemoryAccount).IsCurrent() || closed.Load() != 1 {
		t.Fatal("incorrect grant lifetime")
	}
	if err := v.Add(u); err != nil {
		t.Fatal(err)
	}
	_, releaseNew := v.Attach("81000000-0000-4000-8000-000000000001", func() { closed.Add(1) })
	defer releaseNew()
	release()
	if old.Account.(*MemoryAccount).IsCurrent() {
		t.Fatal("old session revived")
	}
	if err := v.DelByEmail("target"); err != nil {
		t.Fatal(err)
	}
	if closed.Load() != 2 {
		t.Fatal("new session not closed")
	}
}

func TestHysteriaAttachRevoke(t *testing.T) {
	for range 200 {
		v := NewValidator()
		if err := v.Add(testGrant("target", "test")); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var closed atomic.Int32
		var user *protocol.MemoryUser
		var release func()
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; user, release = v.Attach("test", func() { closed.Add(1) }) }()
		go func() {
			defer wg.Done()
			<-start
			if err := v.DelByEmail("target"); err != nil {
				t.Error(err)
			}
		}()
		close(start)
		wg.Wait()
		if user != nil {
			release()
			if closed.Load() != 1 || user.Account.(*MemoryAccount).IsCurrent() {
				t.Fatal("missed session")
			}
		}
		if v.Get("test") != nil {
			t.Fatal("user still active")
		}
	}
}
