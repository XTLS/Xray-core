//go:build linux

package ebpf

import (
	"expvar"
	"sync"
)

var watchers struct {
	sync.Mutex
	set map[*Watcher]struct{}
}

var publish = sync.OnceFunc(
	func() {
		expvar.Publish("ebpf", expvar.Func(collect))
	},
)

// collect sums counters across inbounds that share an interface.
func collect() any {
	watchers.Lock()
	snapshot := make([]*Watcher, 0, len(watchers.set))
	for watcher := range watchers.set {
		snapshot = append(snapshot, watcher)
	}
	watchers.Unlock()

	sum := make(map[string]map[string]uint64)
	for _, watcher := range snapshot {
		decisions, _ := watcher.Decisions()
		for intf, dm := range decisions {
			for k, v := range dm {
				if sum[intf] == nil {
					sum[intf] = make(map[string]uint64)
				}
				sum[intf][k] += v
			}
		}
	}
	return sum
}

func register(w *Watcher) {
	watchers.Lock()
	defer watchers.Unlock()

	if watchers.set == nil {
		watchers.set = make(map[*Watcher]struct{})
	}

	watchers.set[w] = struct{}{}
	publish()
}

func unregister(w *Watcher) {
	watchers.Lock()
	defer watchers.Unlock()

	delete(watchers.set, w)
}
