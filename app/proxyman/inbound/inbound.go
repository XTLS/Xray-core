package inbound

import (
	"context"
	stderrors "errors"
	"sync"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
)

// Manager manages all inbound handlers.
type Manager struct {
	access           sync.RWMutex
	untaggedHandlers []*AlwaysOnInboundHandler
	taggedHandlers   map[string]*AlwaysOnInboundHandler
	running          bool
}

// New returns a new Manager for inbound handlers.
func New(ctx context.Context, config *proxyman.InboundConfig) (*Manager, error) {
	m := &Manager{
		taggedHandlers: make(map[string]*AlwaysOnInboundHandler),
	}
	return m, nil
}

// AddHandler registers an inbound handler and starts it if the manager is already running.
func (m *Manager) AddHandler(ctx context.Context, handler *AlwaysOnInboundHandler) error {
	tag := handler.Tag
	m.access.Lock()
	if existing := m.taggedHandlers[tag]; existing != nil {
		m.access.Unlock()
		if existing != handler {
			if err := handler.Close(); err != nil {
				errors.LogWarningInner(ctx, err, "failed to close handler ", tag)
			}
		}
		return ErrHandlerExists
	}
	defer m.access.Unlock()

	if len(tag) > 0 {
		m.taggedHandlers[tag] = handler
	} else {
		m.untaggedHandlers = append(m.untaggedHandlers, handler)
	}

	if m.running {
		if err := handler.Start(); err != nil {
			if len(tag) > 0 {
				delete(m.taggedHandlers, tag)
			} else {
				m.untaggedHandlers = m.untaggedHandlers[:len(m.untaggedHandlers)-1]
			}
			if err := handler.Close(); err != nil {
				errors.LogWarningInner(ctx, err, "failed to close handler ", tag)
			}
			return err
		}
	}

	return nil
}

var (
	ErrHandlerExists   = stderrors.New("inbound tag already exists")
	ErrHandlerNotFound = stderrors.New("inbound handler not found")
	ErrRestoreHandler  = stderrors.New("failed to restore previous inbound")
)

// ReplaceHandler serializes the listener handoff with other lifecycle changes.
// A fresh copy of the previous handler is needed if the new listener fails.
func (m *Manager) ReplaceHandler(ctx context.Context, next *AlwaysOnInboundHandler, restore func() (*AlwaysOnInboundHandler, error)) error {
	m.access.Lock()
	defer m.access.Unlock()

	tag := next.Tag
	old := m.taggedHandlers[tag]
	if old == nil {
		_ = next.Close()
		return ErrHandlerNotFound
	}
	if err := old.Close(); err != nil {
		errors.LogWarning(ctx, "failed to close replaced inbound")
	}
	if m.running {
		if err := next.Start(); err != nil {
			_ = next.Close()
			previous, restoreErr := restore()
			if restoreErr == nil {
				restoreErr = previous.Start()
				if restoreErr != nil {
					_ = previous.Close()
				}
			}
			if restoreErr != nil {
				delete(m.taggedHandlers, tag)
				return stderrors.Join(ErrRestoreHandler, err, restoreErr)
			}
			m.taggedHandlers[tag] = previous
			return err
		}
	}
	m.taggedHandlers[tag] = next
	return nil
}

// GetHandler implements inbound.Manager.
func (m *Manager) GetHandler(ctx context.Context, tag string) (*AlwaysOnInboundHandler, error) {
	m.access.RLock()
	defer m.access.RUnlock()

	handler, found := m.taggedHandlers[tag]
	if !found {
		return nil, errors.New("handler not found: ", tag)
	}
	return handler, nil
}

// RemoveHandler closes and unregisters the inbound handler with the given tag.
func (m *Manager) RemoveHandler(ctx context.Context, tag string) error {
	if tag == "" {
		return common.ErrNoClue
	}

	m.access.Lock()
	defer m.access.Unlock()

	if handler, found := m.taggedHandlers[tag]; found {
		if err := handler.Close(); err != nil {
			errors.LogWarningInner(ctx, err, "failed to close handler ", tag)
		}
		delete(m.taggedHandlers, tag)
		return nil
	}

	return common.ErrNoClue
}

// ListHandlers returns all registered inbound handlers.
func (m *Manager) ListHandlers(ctx context.Context) []*AlwaysOnInboundHandler {
	m.access.RLock()
	defer m.access.RUnlock()

	response := make([]*AlwaysOnInboundHandler, len(m.untaggedHandlers))
	copy(response, m.untaggedHandlers)

	for _, v := range m.taggedHandlers {
		response = append(response, v)
	}

	return response
}

// Start implements common.Runnable.
func (m *Manager) Start() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = true

	for _, handler := range m.taggedHandlers {
		if err := handler.Start(); err != nil {
			return err
		}
	}

	for _, handler := range m.untaggedHandlers {
		if err := handler.Start(); err != nil {
			return err
		}
	}
	return nil
}

// Close implements common.Closable.
func (m *Manager) Close() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = false

	var errs []interface{}
	for _, handler := range m.taggedHandlers {
		if err := handler.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, handler := range m.untaggedHandlers {
		if err := handler.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) > 0 {
		return errors.New("failed to close all handlers").Base(errors.New(serial.Concat(errs...)))
	}

	return nil
}

// NewHandler creates a new *AlwaysOnInboundHandler based on the given config.
func NewHandler(ctx context.Context, config *configpb.InboundHandlerConfig, pm *policy.Instance, sm *stats.Instance, dispatcher routing.Dispatcher, create CreateProxy) (*AlwaysOnInboundHandler, error) {
	rawReceiverSettings := config.ReceiverSettings
	tag := config.Tag

	rs, ok := rawReceiverSettings.(*proxyman.ReceiverConfig)
	if !ok {
		return nil, errors.New("not a ReceiverConfig")
	}
	receiverCopy := *rs
	receiverSettings := &receiverCopy

	return NewAlwaysOnInboundHandler(ctx, tag, receiverSettings, config.ProxySettings, pm, sm, dispatcher, create)
}
