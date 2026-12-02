package outbound

import (
	"context"
	stderrors "errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

// Manager is to manage all outbound handlers.
type Manager struct {
	access           sync.RWMutex
	defaultHandler   outbound.Handler
	taggedHandler    map[string]outbound.Handler
	untaggedHandlers []outbound.Handler
	running          bool
	tagsCache        *sync.Map
}

// New creates a new Manager.
func New(ctx context.Context, config *proxyman.OutboundConfig) (*Manager, error) {
	m := &Manager{
		taggedHandler: make(map[string]outbound.Handler),
		tagsCache:     &sync.Map{},
	}
	return m, nil
}

// Type implements common.HasType.
func (m *Manager) Type() interface{} {
	return outbound.ManagerType()
}

// Start implements core.Feature
func (m *Manager) Start() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = true

	for _, h := range m.taggedHandler {
		if err := h.Start(); err != nil {
			return err
		}
	}

	for _, h := range m.untaggedHandlers {
		if err := h.Start(); err != nil {
			return err
		}
	}

	return nil
}

// Close implements core.Feature
func (m *Manager) Close() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = false

	var errs []error
	for _, h := range m.taggedHandler {
		errs = append(errs, h.Close())
	}

	for _, h := range m.untaggedHandlers {
		errs = append(errs, h.Close())
	}

	return errors.Combine(errs...)
}

// GetDefaultHandler implements outbound.Manager.
func (m *Manager) GetDefaultHandler() outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	if m.defaultHandler == nil {
		return nil
	}
	return m.defaultHandler
}

// GetHandler implements outbound.Manager.
func (m *Manager) GetHandler(tag string) outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()
	if handler, found := m.taggedHandler[tag]; found {
		return handler
	}
	return nil
}

var (
	ErrHandlerNotFound = stderrors.New("outbound handler not found")
	ErrHandlerExists   = stderrors.New("outbound tag already exists")
	ErrDefaultHandler  = stderrors.New("switch the default outbound before deleting it")
)

// LookupHandler returns a handler and its default status together.
func (m *Manager) LookupHandler(tag string) (outbound.Handler, bool) {
	m.access.RLock()
	defer m.access.RUnlock()
	handler := m.taggedHandler[tag]
	return handler, handler != nil && handler == m.defaultHandler
}

// AddHandler implements outbound.Manager.
func (m *Manager) AddHandler(ctx context.Context, handler outbound.Handler) error {
	m.access.Lock()
	defer m.access.Unlock()

	tag := handler.Tag()
	if tag != "" && m.taggedHandler[tag] != nil {
		return ErrHandlerExists
	}
	if m.running {
		if err := handler.Start(); err != nil {
			return err
		}
	}
	if tag != "" {
		m.taggedHandler[tag] = handler
	} else {
		m.untaggedHandlers = append(m.untaggedHandlers, handler)
	}
	if m.defaultHandler == nil && !outbound.IsVirtual(handler) {
		m.defaultHandler = handler
	}
	m.tagsCache = &sync.Map{}
	return nil
}

// ReplaceHandler starts the replacement before publishing it to dispatchers.
func (m *Manager) ReplaceHandler(ctx context.Context, handler outbound.Handler) error {
	m.access.Lock()
	old := m.taggedHandler[handler.Tag()]
	if old == nil {
		m.access.Unlock()
		return ErrHandlerNotFound
	}
	if outbound.IsVirtual(old) || outbound.IsVirtual(handler) {
		m.access.Unlock()
		return ErrHandlerNotFound
	}
	if m.running {
		if err := handler.Start(); err != nil {
			m.access.Unlock()
			return err
		}
	}
	m.taggedHandler[handler.Tag()] = handler
	if m.defaultHandler == old {
		m.defaultHandler = handler
	}
	m.access.Unlock()
	if err := old.Close(); err != nil {
		errors.LogWarning(ctx, "failed to close replaced outbound")
	}
	return nil
}

// SetDefaultHandler switches the fallback outbound without replacing any handler.
func (m *Manager) SetDefaultHandler(tag string) error {
	m.access.Lock()
	defer m.access.Unlock()
	handler := m.taggedHandler[tag]
	if handler == nil || outbound.IsVirtual(handler) {
		return ErrHandlerNotFound
	}
	m.defaultHandler = handler
	return nil
}

// RemoveHandler implements outbound.Manager.
func (m *Manager) RemoveHandler(ctx context.Context, tag string) error {
	return m.removeHandler(ctx, tag, false, nil)
}

// RemoveManagedHandler protects internal outbounds from management clients.
func (m *Manager) RemoveManagedHandler(ctx context.Context, tag string) error {
	return m.removeHandler(ctx, tag, true, nil)
}

// RemoveHandlerIfSame removes and closes only the observed handler instance.
func (m *Manager) RemoveHandlerIfSame(ctx context.Context, handler outbound.Handler) error {
	return m.removeHandler(ctx, handler.Tag(), false, handler)
}

type DialerProxyReference struct{ Tag string }

func (e DialerProxyReference) Error() string {
	return fmt.Sprintf("outbound %q references this tag as its dialerProxy", e.Tag)
}

func (m *Manager) removeHandler(ctx context.Context, tag string, managed bool, expected outbound.Handler) error {
	m.access.Lock()
	handler := m.taggedHandler[tag]
	if handler == nil || (expected != nil && handler != expected) || (managed && outbound.IsVirtual(handler)) {
		m.access.Unlock()
		return ErrHandlerNotFound
	}
	if m.defaultHandler == handler {
		m.access.Unlock()
		return ErrDefaultHandler
	}
	if managed {
		for _, other := range m.taggedHandler {
			if other != handler && usesDialerProxy(other, tag) {
				m.access.Unlock()
				return DialerProxyReference{other.Tag()}
			}
		}
		for _, other := range m.untaggedHandlers {
			if usesDialerProxy(other, tag) {
				m.access.Unlock()
				return DialerProxyReference{}
			}
		}
	}
	delete(m.taggedHandler, tag)
	m.tagsCache = &sync.Map{}
	m.access.Unlock()
	if err := handler.Close(); err != nil {
		errors.LogWarning(ctx, "failed to close removed outbound")
	}
	return nil
}

// ListHandlers implements outbound.Manager.
func (m *Manager) ListHandlers(ctx context.Context) []outbound.Handler {
	handlers, _ := m.SnapshotHandlers()
	return handlers
}

// SnapshotHandlers reads the handler list and current default under the same lock.
func (m *Manager) SnapshotHandlers() ([]outbound.Handler, outbound.Handler) {
	m.access.RLock()
	defer m.access.RUnlock()

	response := make([]outbound.Handler, len(m.untaggedHandlers))
	copy(response, m.untaggedHandlers)

	for _, v := range m.taggedHandler {
		response = append(response, v)
	}

	return response, m.defaultHandler
}

// Select implements outbound.HandlerSelector.
func (m *Manager) Select(selectors []string) []string {
	m.access.RLock()
	defer m.access.RUnlock()

	key := strings.Join(selectors, "\x00")
	if cache, ok := m.tagsCache.Load(key); ok {
		return slices.Clone(cache.([]string))
	}

	tags := make([]string, 0, len(selectors))

	for tag := range m.taggedHandler {
		for _, selector := range selectors {
			if strings.HasPrefix(tag, selector) {
				tags = append(tags, tag)
				break
			}
		}
	}

	sort.Strings(tags)
	m.tagsCache.Store(key, slices.Clone(tags))

	return tags
}

func init() {
	common.Must(common.RegisterConfig((*proxyman.OutboundConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*proxyman.OutboundConfig))
	}))
	common.Must(common.RegisterConfig((*core.OutboundHandlerConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewHandler(ctx, config.(*core.OutboundHandlerConfig))
	}))
}

func usesDialerProxy(handler outbound.Handler, tag string) bool {
	h, ok := handler.(*Handler)
	return ok && h.streamSettings != nil && h.streamSettings.SocketSettings != nil &&
		h.streamSettings.SocketSettings.DialerProxy == tag
}
