//go:build linux

package wireguard

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// capEffFromProcStatus reads the effective capability set of this process the
// way the kernel publishes it for people: the CapEff line of /proc/self/status,
// a 64-bit hex mask. It shares no code with KernelTunSupported, which asks
// capget(2), so it is an independent answer to the same question.
func capEffFromProcStatus(t *testing.T) uint64 {
	t.Helper()
	f, err := os.Open("/proc/self/status")
	if err != nil {
		t.Skipf("no /proc/self/status: %v", err)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if v, ok := strings.CutPrefix(s.Text(), "CapEff:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			if err != nil {
				t.Fatalf("CapEff %q: %v", v, err)
			}
			return mask
		}
	}
	t.Fatalf("no CapEff line in /proc/self/status (scan error: %v)", s.Err())
	return 0
}

// TestKernelTunSupported checks the answer against /proc/self/status and, by
// calling it repeatedly, that the call leaves its caller intact.
//
// capget(2) with LINUX_CAPABILITY_VERSION_3 writes TWO __user_cap_data_struct
// (24 bytes). Asked into a single unix.CapUserData (12 bytes), the kernel
// overran it onto the stack; on 32-bit ARM that overwrote a saved return
// address and xray died while building a WireGuard outbound
// ("fatal error: unknown caller pc" / "traceback did not unwind completely").
// On that target this test crashed the test binary before the fix; the 64-bit
// stack layouts we measured happened to absorb the overrun, so there the
// comparison with CapEff is what the test proves.
func TestKernelTunSupported(t *testing.T) {
	want := capEffFromProcStatus(t)&(1<<unix.CAP_NET_ADMIN) != 0
	for i := 0; i < 64; i++ {
		got, err := KernelTunSupported()
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if got != want {
			t.Fatalf("call %d: KernelTunSupported() = %v, CapEff in /proc/self/status says CAP_NET_ADMIN = %v", i, got, want)
		}
	}
}
