//go:build linux

package ebpf

import (
	"encoding/json"
	"expvar"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/vishvananda/netlink"
)

type blockingDecisions struct {
	entered chan struct{}
	release chan struct{}
}

func (*blockingDecisions) Close() error { return nil }
func (b *blockingDecisions) Decisions() (map[string]uint64, error) {
	close(b.entered)
	<-b.release
	return nil, nil
}

func TestCollectDoesNotBlockUnregister(t *testing.T) {
	counters := &blockingDecisions{entered: make(chan struct{}), release: make(chan struct{})}
	w := &Watcher{attachments: map[int]attachment{
		1: {name: "lan0", attached: counters},
	}}
	register(w)
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		collect()
	}()
	t.Cleanup(func() {
		close(counters.release)
		<-collected
		unregister(w)
	})
	select {
	case <-counters.entered:
	case <-time.After(time.Second):
		t.Fatal("collection did not read counters")
	}

	unregistered := make(chan struct{})
	go func() {
		unregister(w)
		close(unregistered)
	}()
	select {
	case <-unregistered:
	case <-time.After(time.Second):
		t.Fatal("slow counter read blocked watcher unregistration")
	}
}

func TestExpvar(t *testing.T) {
	lan := newFakeWatcher(&fakeHost{
		devs: []netlink.Link{dev(1, "lan0")}, open: map[int]int{},
	}, "lan*")
	br := newFakeWatcher(&fakeHost{
		devs: []netlink.Link{dev(2, "br-1")}, open: map[int]int{},
	}, "br-*")
	for _, w := range []*Watcher{lan, br} {
		mustSync(t, w)
		register(w)
	}

	read := func() map[string]map[string]uint64 {
		t.Helper()
		var got map[string]map[string]uint64
		err := json.Unmarshal([]byte(expvar.Get("ebpf").String()), &got)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	want := map[string]map[string]uint64{
		"lan0": {"to_xray_tcp": 1},
		"br-1": {"to_xray_tcp": 2},
	}
	if diff := cmp.Diff(want, read()); diff != "" {
		t.Fatalf("ebpf (-want +got):\n%s", diff)
	}

	unregister(br)
	unregister(br) // Close may run twice
	delete(want, "br-1")
	if diff := cmp.Diff(want, read()); diff != "" {
		t.Fatalf("after unregister (-want +got):\n%s", diff)
	}
	unregister(lan)
}

func (*blockingDecisions) Attached(int) (bool, error) { return true, nil }
