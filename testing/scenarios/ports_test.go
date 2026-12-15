package scenarios

import (
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
)

var (
	portsMu      sync.Mutex
	claimedPorts = make(map[int]bool)
)

func pickPort(t *testing.T) xnet.Port {
	t.Helper()
	return pickPortRange(t, 1)
}

// Child processes bind these ports after receiving their config. Keep concurrent
// scenarios out of each other's ranges, including ports used by both TCP and UDP.
func pickPortRange(t *testing.T, count int) xnet.Port {
	t.Helper()
	portsMu.Lock()
	defer portsMu.Unlock()
	// Stay below the usual ephemeral range used by the local echo servers.
	const low, high = 10000, 30000
	for range 100 {
		first := low + rand.IntN(high-low-count+1)
		available := true
		for port := first; port < first+count; port++ {
			if claimedPorts[port] || !portAvailable(port) {
				available = false
				break
			}
		}
		if available {
			for port := first; port < first+count; port++ {
				claimedPorts[port] = true
			}
			t.Cleanup(func() {
				portsMu.Lock()
				defer portsMu.Unlock()
				for port := first; port < first+count; port++ {
					delete(claimedPorts, port)
				}
			})
			return xnet.Port(first)
		}
	}
	t.Fatalf("could not find %d available consecutive ports", count)
	return 0
}

func portAvailable(port int) bool {
	addr := "127.0.0.1:" + strconv.Itoa(port)
	tcp, err := net.Listen("tcp4", addr)
	if err != nil {
		return false
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return false
	}
	udp.Close()
	return true
}
