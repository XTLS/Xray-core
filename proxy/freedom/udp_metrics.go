package freedom

import (
	"context"
	"maps"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
)

// Count only completed UDP relays, after dial and admission. A timer may
// fire after the relay returns, so never increment a counter in its callback.
type udpEnd uint8

const (
	udpCompleted udpEnd = iota
	udpTimer
	udpCanceled
	udpDeadline
	udpFailed
	udpEndCount
)

// Group the initial destination only. An XUDP relay may later carry other targets.
var (
	portGroups = [...]string{"other", "53", "443", "3478"}
	udpEnds    [len(portGroups)][udpEndCount]atomic.Uint64
)

func udpPortGroup(port net.Port) int {
	switch port {
	case 53:
		return 1
	case 443:
		return 2
	case 3478:
		return 3
	default:
		return 0
	}
}

func udpResult(err error, timerFired bool) udpEnd {
	switch err {
	case nil:
		return udpCompleted
	case context.Canceled:
		if timerFired {
			return udpTimer
		}
		return udpCanceled
	case context.DeadlineExceeded:
		return udpDeadline
	default:
		return udpFailed
	}
}

// UDPRelayEnds snapshots process totals. Timer includes one-way timeouts.
// A cancellation does not identify the peer that initiated the close.
func UDPRelayEnds() map[string]map[string]uint64 {
	groups := make(map[string]map[string]uint64, len(portGroups))
	for i, group := range portGroups {
		counts := &udpEnds[i]
		groups[group] = map[string]uint64{
			"completed": counts[udpCompleted].Load(),
			"timer":     counts[udpTimer].Load(),
			"canceled":  counts[udpCanceled].Load(),
			"deadline":  counts[udpDeadline].Load(),
			"error":     counts[udpFailed].Load(),
		}
	}
	return groups
}

var detail3478 = struct {
	sync.Mutex
	values map[string]uint64
}{values: make(map[string]uint64)}

func record3478(detail string) {
	detail3478.Lock()
	defer detail3478.Unlock()
	detail3478.values[detail]++
}

// UDP3478Details splits the existing 3478 totals by the first relay task result.
func UDP3478Details() map[string]uint64 {
	detail3478.Lock()
	defer detail3478.Unlock()
	return maps.Clone(detail3478.values)
}
