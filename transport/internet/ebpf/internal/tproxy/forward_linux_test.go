//go:build linux

package tproxy

import (
	"os"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func isolate(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	// Leave the thread locked so it exits with its network namespace.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	// Run serially because route references are process-wide.
	rar.mu.Lock()
	rar.rc = 0
	rar.mu.Unlock()
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	// bpf_fib_lookup reports FWD_DISABLED without it.
	err = os.WriteFile(
		"/proc/sys/net/ipv4/conf/all/forwarding", []byte("1"), 0o644,
	)
	if err != nil {
		t.Fatal(err)
	}
}
