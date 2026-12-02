package runtime

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"

	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	xlog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/version"
	"github.com/xtls/xray-core/core/configpb"
)

// Instance owns the application components of an Xray server.
type Instance struct {
	Ctx        context.Context
	cancel     context.CancelFunc
	statusLock sync.Mutex
	closed     bool
	closeErr   error
	running    atomic.Bool
	components []common.Runnable

	Inbound     *inbound.Manager
	Outbound    *outbound.Manager
	Dispatcher  routing.Dispatcher
	Router      *router.Router
	Policy      *policy.Instance
	Stats       *stats.Instance
	DNS         dnstypes.Client
	FakeDNS     dnstypes.FakeDNSEngine
	Observatory observatory.Observatory
	Logger      *log.Instance
	AddInbound  func(*configpb.InboundHandlerConfig) error
	AddOutbound func(*configpb.OutboundHandlerConfig) error
}

// NewInstance creates the instance root used for listeners and independent sessions.
func NewInstance(ctx context.Context) *Instance {
	s := &Instance{}
	ctx = ContextWithInstance(ctx, s)
	s.Ctx, s.cancel = context.WithCancel(ctx)
	return s
}

type instanceKey struct{}

// ContextWithInstance associates an instance with the caller's context.
func ContextWithInstance(ctx context.Context, instance *Instance) context.Context {
	if FromContext(ctx) == instance {
		return ctx
	}
	return context.WithValue(ctx, instanceKey{}, instance)
}

func FromContext(ctx context.Context) *Instance {
	instance, _ := ctx.Value(instanceKey{}).(*Instance)
	return instance
}

func MustFromContext(ctx context.Context) *Instance {
	instance := FromContext(ctx)
	if instance == nil {
		panic("X is not in context.")
	}
	return instance
}

// AddComponents appends runnables in startup order.
func (s *Instance) AddComponents(components ...common.Runnable) {
	s.components = append(s.components, components...)
}

// ListComponents returns a snapshot of registered components.
func (s *Instance) ListComponents() []common.Runnable {
	return slices.Clone(s.components)
}

func (s *Instance) IsRunning() bool { return s.running.Load() }

// Start starts the instance and its components. An instance can be started only once.
//
// xray:api:stable
func (s *Instance) Start() error {
	s.statusLock.Lock()
	defer s.statusLock.Unlock()

	if err := s.Ctx.Err(); err != nil {
		return err
	}
	s.running.Store(true)
	for _, component := range s.components {
		if err := s.Ctx.Err(); err != nil {
			return errors.Combine(err, s.closeLocked())
		}
		if err := component.Start(); err != nil {
			return errors.Combine(err, s.closeLocked())
		}
	}
	// Abort startup if the instance was canceled while the last component was starting.
	if err := s.Ctx.Err(); err != nil {
		return errors.Combine(err, s.closeLocked())
	}
	// Keep the core startup message used by launchers to detect readiness.
	if xlog.GetSeverity() >= xlog.Severity_Warning {
		xlog.Record(&xlog.GeneralMessage{
			Severity: xlog.Severity_Warning,
			Content:  "core: Xray " + version.String() + " started",
		})
	}
	return nil
}

// Close shuts down the instance in reverse startup order.
func (s *Instance) Close() error {
	// Cancel first so an in-flight Start observes s.Ctx.Err() and unwinds before we wait on statusLock.
	s.cancel()

	s.statusLock.Lock()
	defer s.statusLock.Unlock()

	return s.closeLocked()
}

func (s *Instance) closeLocked() error {
	if s.closed {
		return s.closeErr
	}
	s.closed = true
	s.running.Store(false)
	s.cancel()
	var errs []error
	for i := len(s.components) - 1; i >= 0; i-- {
		errs = append(errs, s.components[i].Close())
	}
	s.closeErr = errors.Combine(errs...)
	return s.closeErr
}
