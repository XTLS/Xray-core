package proxyman

import (
	"sync"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/stats"
)

// TrafficCounters selects the counters for a new connection using the current
// system policy. Existing connections keep their selected counters.
func TrafficCounters(policies *policy.Instance, manager *stats.Instance, scope, tag string) func() (stats.Counter, stats.Counter) {
	if tag == "" || policies == nil || manager == nil {
		return func() (stats.Counter, stats.Counter) { return nil, nil }
	}
	prefix := scope + ">>>" + tag + ">>>traffic>>>"
	uplink := sync.OnceValue(func() stats.Counter {
		counter, _ := manager.GetOrRegisterCounter(prefix + "uplink")
		return counter
	})
	downlink := sync.OnceValue(func() stats.Counter {
		counter, _ := manager.GetOrRegisterCounter(prefix + "downlink")
		return counter
	})
	selectCounters := func() (up, down stats.Counter) {
		settings := policies.ForSystem().Stats
		upEnabled, downEnabled := settings.InboundUplink, settings.InboundDownlink
		if scope == "outbound" {
			upEnabled, downEnabled = settings.OutboundUplink, settings.OutboundDownlink
		}
		if upEnabled {
			up = uplink()
		}
		if downEnabled {
			down = downlink()
		}
		return
	}
	selectCounters()
	return selectCounters
}
