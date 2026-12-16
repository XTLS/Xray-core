package net

import "testing"

func TestIsLocalInvalidationDuringRefresh(t *testing.T) {
	original, previous := InterfaceAddrs, localIPCache.Swap(nil)
	defer func() {
		InterfaceAddrs = original
		localIPCache.Store(previous)
	}()

	ip := ParseIP("172.18.0.1")
	calls := 0
	InterfaceAddrs = func() ([]Addr, error) {
		calls++
		if calls == 1 {
			// The interface gets its address while the old snapshot is being read.
			InvalidateLocalIPCache()
			return nil, nil
		}
		return []Addr{&IPNet{IP: ip}}, nil
	}

	if local, err := IsLocal(ip); err != nil || !local {
		t.Fatalf("lookup after invalidation = %v, %v", local, err)
	}
	if local, err := IsLocal(ParseIP("192.0.2.1")); err != nil || local {
		t.Fatalf("non-local lookup = %v, %v", local, err)
	}
	if calls != 2 {
		t.Fatalf("got %d interface enumerations, want 2", calls)
	}
}
