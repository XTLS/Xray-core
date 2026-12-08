package stats

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
)

// Manager is an implementation of Manager.
type Instance struct {
	access     sync.RWMutex
	counters   map[string]*counterImpl
	onlineMaps map[string]*onlineMapImpl
	channels   map[string]*ChannelImpl
	running    bool
}

// NewManager creates an instance of Statistics Manager.
func NewManager(ctx context.Context, config *Config) (*Instance, error) {
	m := &Instance{
		counters:   make(map[string]*counterImpl),
		onlineMaps: make(map[string]*onlineMapImpl),
		channels:   make(map[string]*ChannelImpl),
	}

	return m, nil
}

// Type implements common.HasType.
func (*Instance) Type() interface{} {
	return ManagerType()
}

// RegisterCounter implements Manager.
func (m *Instance) RegisterCounter(name string) (Counter, error) {
	m.access.Lock()
	defer m.access.Unlock()

	if _, found := m.counters[name]; found {
		return nil, errors.New("counterImpl ", name, " already registered.")
	}
	errors.LogDebug(context.Background(), "create new counter ", name)
	c := new(counterImpl)
	m.counters[name] = c
	return c, nil
}

// GetOrRegisterCounter implements Manager.
func (m *Instance) GetOrRegisterCounter(name string) (Counter, error) {
	m.access.Lock()
	defer m.access.Unlock()

	if c, found := m.counters[name]; found {
		return c, nil
	}
	errors.LogDebug(context.Background(), "create new counter ", name)
	c := new(counterImpl)
	m.counters[name] = c
	return c, nil
}

// UnregisterCounter implements Manager.
func (m *Instance) UnregisterCounter(name string) error {
	m.access.Lock()
	defer m.access.Unlock()

	if _, found := m.counters[name]; found {
		errors.LogDebug(context.Background(), "remove counter ", name)
		delete(m.counters, name)
	}
	return nil
}

// GetCounter implements Manager.
func (m *Instance) GetCounter(name string) Counter {
	m.access.RLock()
	defer m.access.RUnlock()

	if c, found := m.counters[name]; found {
		return c
	}
	return nil
}

// VisitCounters calls visitor function on all managed counters.
func (m *Instance) VisitCounters(visitor func(string, Counter) bool) {
	m.access.RLock()
	defer m.access.RUnlock()

	for name, c := range m.counters {
		if !visitor(name, c) {
			break
		}
	}
}

// RegisterOnlineMap implements Manager.
func (m *Instance) RegisterOnlineMap(name string) (OnlineMap, error) {
	m.access.Lock()
	defer m.access.Unlock()

	if _, found := m.onlineMaps[name]; found {
		return nil, errors.New("onlineMapImpl ", name, " already registered.")
	}
	errors.LogDebug(context.Background(), "create new onlineMapImpl ", name)
	om := NewOnlineMap()
	m.onlineMaps[name] = om
	return om, nil
}

// GetOrRegisterOnlineMap implements Manager.
func (m *Instance) GetOrRegisterOnlineMap(name string) (OnlineMap, error) {
	m.access.Lock()
	defer m.access.Unlock()

	if om, found := m.onlineMaps[name]; found {
		return om, nil
	}
	errors.LogDebug(context.Background(), "create new onlineMapImpl ", name)
	om := NewOnlineMap()
	m.onlineMaps[name] = om
	return om, nil
}

// UnregisterOnlineMap implements Manager.
func (m *Instance) UnregisterOnlineMap(name string) error {
	m.access.Lock()
	defer m.access.Unlock()

	if _, found := m.onlineMaps[name]; found {
		errors.LogDebug(context.Background(), "remove onlineMapImpl ", name)
		delete(m.onlineMaps, name)
	}
	return nil
}

// GetOnlineMap implements Manager.
func (m *Instance) GetOnlineMap(name string) OnlineMap {
	m.access.RLock()
	defer m.access.RUnlock()

	if om, found := m.onlineMaps[name]; found {
		return om
	}
	return nil
}

// VisitOnlineMaps calls visitor function on all managed online maps.
// The visitor runs under a read lock; it must not call RegisterOnlineMap or UnregisterOnlineMap (would deadlock).
func (m *Instance) VisitOnlineMaps(visitor func(string, OnlineMap) bool) {
	m.access.RLock()
	defer m.access.RUnlock()
	for name, om := range m.onlineMaps {
		if !visitor(name, om) {
			break
		}
	}
}

// RegisterChannel implements Manager.
func (m *Instance) RegisterChannel(name string) (Channel, error) {
	m.access.Lock()
	defer m.access.Unlock()

	if _, found := m.channels[name]; found {
		return nil, errors.New("ChannelImpl ", name, " already registered.")
	}
	errors.LogDebug(context.Background(), "create new channel ", name)
	c := NewChannel(&ChannelConfig{BufferSize: 64, Blocking: false})
	m.channels[name] = c
	if m.running {
		return c, c.Start()
	}
	return c, nil
}

// GetOrRegisterChannel implements Manager.
func (m *Instance) GetOrRegisterChannel(name string) (Channel, error) {
	m.access.Lock()
	defer m.access.Unlock()

	if c, found := m.channels[name]; found {
		return c, nil
	}
	errors.LogDebug(context.Background(), "create new channel ", name)
	c := NewChannel(&ChannelConfig{BufferSize: 64, Blocking: false})
	if m.running {
		// Start before publishing so no goroutine can observe an unstarted channel.
		if err := c.Start(); err != nil {
			return nil, err
		}
	}
	m.channels[name] = c
	return c, nil
}

// UnregisterChannel implements Manager.
func (m *Instance) UnregisterChannel(name string) error {
	m.access.Lock()
	defer m.access.Unlock()

	if c, found := m.channels[name]; found {
		errors.LogDebug(context.Background(), "remove channel ", name)
		delete(m.channels, name)
		return c.Close()
	}
	return nil
}

// GetChannel implements Manager.
func (m *Instance) GetChannel(name string) Channel {
	m.access.RLock()
	defer m.access.RUnlock()

	if c, found := m.channels[name]; found {
		return c
	}
	return nil
}

// GetAllOnlineUsers implements Manager.
func (m *Instance) GetAllOnlineUsers() []string {
	m.access.RLock()
	defer m.access.RUnlock()

	usersOnline := make([]string, 0, len(m.onlineMaps))
	for user, om := range m.onlineMaps {
		if om.Count() > 0 {
			usersOnline = append(usersOnline, user)
		}
	}

	return usersOnline
}

// Start implements common.Runnable.
func (m *Instance) Start() error {
	m.access.Lock()
	defer m.access.Unlock()
	m.running = true
	errs := []error{}
	for _, channel := range m.channels {
		if err := channel.Start(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) != 0 {
		return errors.Combine(errs...)
	}
	return nil
}

// Close implement common.Closable.
func (m *Instance) Close() error {
	m.access.Lock()
	defer m.access.Unlock()
	m.running = false
	for name := range m.onlineMaps {
		errors.LogDebug(context.Background(), "remove onlineMapImpl ", name)
		delete(m.onlineMaps, name)
	}
	errs := []error{}
	for name, channel := range m.channels {
		errors.LogDebug(context.Background(), "remove channel ", name)
		delete(m.channels, name)
		if err := channel.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) != 0 {
		return errors.Combine(errs...)
	}
	return nil
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewManager(ctx, config.(*Config))
	}))
}
