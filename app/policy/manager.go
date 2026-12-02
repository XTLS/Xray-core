package policy

import (
	"context"
	"sync"
	"time"
)

// Instance provides policy settings. Its zero value uses the built-in defaults.
type Instance struct {
	mu     sync.RWMutex
	levels map[uint32]*Policy
	system *SystemPolicy
}

// New creates new Policy manager instance.
func New(ctx context.Context, config *Config) (*Instance, error) {
	m := &Instance{
		levels: make(map[uint32]*Policy),
		system: config.System,
	}
	if len(config.Level) > 0 {
		for lv, p := range config.Level {
			pp := defaultPolicy()
			pp.overrideWith(p)
			m.levels[lv] = pp
		}
	}

	return m, nil
}

// ForLevel returns the policy for the given user level.
func (m *Instance) ForLevel(level uint32) Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if p, ok := m.levels[level]; ok {
		return p.ToCorePolicy()
	}
	p := SessionDefault()
	if m.levels == nil && level == 1 {
		p.Timeouts.ConnectionIdle = 600 * time.Second
	}
	return p
}

// ForSystem returns the system policy.
func (m *Instance) ForSystem() System {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.system == nil {
		return System{}
	}
	return m.system.ToCorePolicy()
}

// Start implements common.Runnable.Start().
func (m *Instance) Start() error {
	return nil
}

// Close implements common.Closable.Close().
func (m *Instance) Close() error {
	return nil
}

func (m *Instance) Snapshot() (map[uint32]Session, System) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	levels := make(map[uint32]Session, len(m.levels))
	for level, config := range m.levels {
		levels[level] = config.ToCorePolicy()
	}
	var system System
	if m.system != nil {
		system = m.system.ToCorePolicy()
	}
	return levels, system
}

func (m *Instance) SetLevel(level uint32, config *Policy) {
	p := defaultPolicy()
	p.overrideWith(config)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.levels == nil {
		m.levels = make(map[uint32]*Policy)
	}
	m.levels[level] = p
}

func (m *Instance) DeleteLevel(level uint32) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, exists := m.levels[level]
	delete(m.levels, level)
	return exists
}

func (m *Instance) SetSystem(config *SystemPolicy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.system = config
}
