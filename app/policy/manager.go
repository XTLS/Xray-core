package policy

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/features/policy"
)

// Instance is an instance of Policy manager.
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

// Type implements common.HasType.
func (*Instance) Type() interface{} {
	return policy.ManagerType()
}

// ForLevel implements policy.Manager.
func (m *Instance) ForLevel(level uint32) policy.Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if p, ok := m.levels[level]; ok {
		return p.ToCorePolicy()
	}
	return policy.SessionDefault()
}

// ForSystem implements policy.Manager.
func (m *Instance) ForSystem() policy.System {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.system == nil {
		return policy.System{}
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

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*Config))
	}))
}

func (m *Instance) Snapshot() (map[uint32]policy.Session, policy.System) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	levels := make(map[uint32]policy.Session, len(m.levels))
	for level, config := range m.levels {
		levels[level] = config.ToCorePolicy()
	}
	var system policy.System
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
