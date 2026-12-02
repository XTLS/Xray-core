package proxyman

import (
	"sync"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
)

// TrafficCounters selects the counters for a new connection using the current
// system policy. Existing connections keep their selected counters.
func TrafficCounters(instance *core.Instance, scope, tag string) func() (stats.Counter, stats.Counter) {
	if tag == "" {
		return func() (stats.Counter, stats.Counter) { return nil, nil }
	}
	policies := instance.GetFeature(policy.ManagerType()).(policy.Manager)
	manager := instance.GetFeature(stats.ManagerType()).(stats.Manager)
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
