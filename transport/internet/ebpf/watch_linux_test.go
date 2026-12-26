//go:build linux

package ebpf

import (
	goerrors "errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/vishvananda/netlink"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// fakeHost lets sync run without root.
type fakeHost struct {
	devs    []netlink.Link
	listErr error
	// The next interrupted lists return only devs[0], like a racing dump.
	interrupted int
	lists       int          // calls to links
	fail        map[int]bool // attach to these indexes fails
	open        map[int]int  // index -> programs attached and not closed yet
}

func (fh *fakeHost) attach(
	index int, _ netip.AddrPort, _ []net.Network,
) (attached, error) {
	if fh.fail[index] {
		return nil, errors.New("attach failed")
	}
	fh.open[index]++
	return &fakeAttachment{host: fh, index: index}, nil
}

func (fh *fakeHost) links() ([]netlink.Link, error) {
	fh.lists++
	if fh.interrupted > 0 {
		fh.interrupted--
		return fh.devs[:1], netlink.ErrDumpInterrupted
	}
	return fh.devs, fh.listErr
}

type fakeAttachment struct {
	host   *fakeHost
	index  int
	closed bool
	// Fail after detachment, like a transient route cleanup failure.
	cleanupFailures int
}

func (s *fakeAttachment) Close() error {
	if s.cleanupFailures > 0 {
		s.cleanupFailures--
		if !s.closed {
			s.closed = true
			s.host.open[s.index]--
		}
		return errors.New("route cleanup failed")
	}
	if s.closed {
		return nil
	}
	s.closed = true
	s.host.open[s.index]--
	return nil
}

func (s *fakeAttachment) Decisions() (map[string]uint64, error) {
	return map[string]uint64{"to_xray_tcp": uint64(s.index)}, nil
}

func newFakeWatcher(fh *fakeHost, patterns ...string) *Watcher {
	return &Watcher{
		opts:        WatchOptions{Patterns: patterns},
		links:       fh.links,
		attach:      fh.attach,
		attachments: make(map[int]attachment),
	}
}

func dev(index int, name string) netlink.Link {
	return &netlink.Dummy{Index: index, Name: name}
}

func (fh *fakeHost) wantOpen(t *testing.T, w *Watcher, indexes ...int) {
	t.Helper()
	want := map[int]int{}
	for _, i := range indexes {
		want[i] = 1
	}
	got := map[int]int{}
	for i, n := range fh.open {
		if n != 0 {
			got[i] = n
		}
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("open programs by index (-want +got):\n%s", diff)
	}
	attached := slices.Sorted(maps.Keys(w.attachments))
	if diff := cmp.Diff(
		slices.Sorted(maps.Keys(want)),
		attached,
		cmpopts.EquateEmpty(),
	); diff != "" {
		t.Fatalf("attached indexes (-want +got):\n%s", diff)
	}
}

func mustSync(t *testing.T, w *Watcher) {
	t.Helper()
	if err := w.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestSyncRetriesPartialCleanup(t *testing.T) {
	for _, desiredAgain := range []bool{false, true} {
		t.Run(fmt.Sprintf("desiredAgain=%v", desiredAgain), func(t *testing.T) {
			fh := &fakeHost{
				devs: []netlink.Link{dev(1, "lan0")},
				open: map[int]int{},
			}
			w := newFakeWatcher(fh, "lan*")
			t.Cleanup(func() {
				if err := w.close(); err != nil {
					t.Error(err)
				}
			})
			mustSync(t, w)
			old := w.attachments[1].attached.(*fakeAttachment)
			old.cleanupFailures = 2

			fh.devs[0] = dev(1, "old0")
			if err := w.sync(t.Context()); err == nil {
				t.Fatal("expected partial cleanup failure")
			}
			if !old.closed || fh.open[1] != 0 || !w.attachments[1].closing {
				t.Fatal("detached attachment must remain marked for cleanup")
			}
			if desiredAgain {
				fh.devs[0] = dev(1, "lan0")
			}
			if err := w.sync(t.Context()); err == nil {
				t.Fatal("expected retry failure")
			}
			if fh.open[1] != 0 || w.attachments[1].attached != old {
				t.Fatal("failed cleanup must retain the old entry without reattaching")
			}

			mustSync(t, w)
			if desiredAgain {
				fh.wantOpen(t, w, 1)
				a := w.attachments[1]
				if a.closing || a.attached == old {
					t.Fatal("must replace the partially closed attachment")
				}
			} else {
				fh.wantOpen(t, w)
			}
		})
	}
}

func TestSync(t *testing.T) {
	fh := &fakeHost{
		devs: []netlink.Link{
			dev(1, "lo"),
			dev(2, "lan0"),
			dev(3, "lan1"),
			dev(4, "wan0"),
		},
		fail: map[int]bool{},
		open: map[int]int{},
	}
	w := newFakeWatcher(fh, "lan*")

	mustSync(t, w)
	fh.wantOpen(t, w, 2, 3)

	t.Log("nothing changed: no attach, no close")
	mustSync(t, w)
	fh.wantOpen(t, w, 2, 3)

	t.Log("lan1 renamed to old1: detached")
	fh.devs[2] = dev(3, "old1")
	mustSync(t, w)
	fh.wantOpen(t, w, 2)

	t.Log("renamed back: attached again")
	fh.devs[2] = dev(3, "lan1")
	mustSync(t, w)
	fh.wantOpen(t, w, 2, 3)

	t.Log("lan1 renamed to lan5, still matching: one program in the end")
	fh.devs[2] = dev(3, "lan5")
	mustSync(t, w)
	fh.wantOpen(t, w, 2, 3)
	fh.devs[2] = dev(3, "lan1")
	mustSync(t, w)

	t.Log("lan0 deleted and created again: new index, old one closed")
	fh.devs[1] = dev(5, "lan0")
	mustSync(t, w)
	fh.wantOpen(t, w, 3, 5)

	t.Log("attach to a new lan2 fails: error names it, the others stay")
	fh.devs = append(fh.devs, dev(6, "lan2"))
	fh.fail[6] = true
	err := w.sync(t.Context())
	if err == nil || !strings.Contains(err.Error(), "lan2") {
		t.Fatalf("err = %v, want an error naming lan2", err)
	}
	fh.wantOpen(t, w, 3, 5)

	t.Log("next sync retries it")
	fh.fail[6] = false
	mustSync(t, w)
	fh.wantOpen(t, w, 3, 5, 6)

	t.Log("listing fails: error, nothing detached")
	fh.listErr = errors.New("netlink is down")
	if err := w.sync(t.Context()); err == nil {
		t.Fatal("sync worked with a failing list, want an error")
	}
	fh.wantOpen(t, w, 3, 5, 6)

	t.Log("close detaches everything")
	if err := w.close(); err != nil {
		t.Fatal(err)
	}
	fh.wantOpen(t, w)
}

func TestSyncInterrupted(t *testing.T) {
	fh := &fakeHost{
		devs:        []netlink.Link{dev(1, "lan0"), dev(2, "lan1")},
		interrupted: 2,
		open:        map[int]int{},
	}
	w := newFakeWatcher(fh, "lan*")

	t.Log("interrupted twice: retried, lan1 not missed")
	mustSync(t, w)
	fh.wantOpen(t, w, 1, 2)
	if fh.lists != 3 {
		t.Fatalf("listed %d times, want 3: stop at a clean list", fh.lists)
	}

	t.Log("interrupted every time: error, lan1 not detached")
	fh.interrupted = math.MaxInt
	err := w.sync(t.Context())
	if !goerrors.Is(err, netlink.ErrDumpInterrupted) {
		t.Fatalf("err = %v, want ErrDumpInterrupted", err)
	}
	fh.wantOpen(t, w, 1, 2)
}

func TestDecisions(t *testing.T) {
	fh := &fakeHost{
		devs: []netlink.Link{dev(1, "lan0"), dev(2, "lan1")},
		open: map[int]int{},
	}
	w := newFakeWatcher(fh, "lan*")
	both := fh.devs

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 100 {
			fh.devs = both[:1+i%2]
			mustSync(t, w)
		}
	}()
	for range 100 {
		if _, err := w.Decisions(); err != nil {
			t.Fatal(err)
		}
	}
	<-done

	d, err := w.Decisions()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]uint64{
		"lan0": {"to_xray_tcp": 1},
		"lan1": {"to_xray_tcp": 2},
	}
	if diff := cmp.Diff(want, d); diff != "" {
		t.Fatalf("Decisions (-want +got):\n%s", diff)
	}
}

func (*fakeAttachment) Attached(int) (bool, error) { return true, nil }
