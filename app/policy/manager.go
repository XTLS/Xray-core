package policy

import (
	"context"
	"time"
)

// Instance provides policy settings. Its zero value uses the built-in defaults.
type Instance struct {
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
