package runtime

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/app/dispatcher"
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
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/version"
)

// Instance owns the application components of an Xray server.
type Instance struct {
	ctx        context.Context
	cancel     context.CancelFunc
	statusLock sync.Mutex
	running    atomic.Bool
	components []common.Runnable

	Inbound     *inbound.Manager
	Outbound    *outbound.Manager
	Dispatcher  *dispatcher.DefaultDispatcher
	Routing     *router.Router
	Policy      *policy.Instance
	Stats       *stats.Instance
	DNSClient   dnstypes.Client
	FakeDNS     dnstypes.FakeDNSEngine
	Observatory observatory.Observatory
	Log         *log.Instance
}

// New creates the instance root used for listeners and independent sessions.
func New(ctx context.Context) *Instance {
	s := new(Instance)
	s.ctx, s.cancel = context.WithCancel(session.ContextWithInstance(ctx, s))
	return s
}

func (s *Instance) Context() context.Context { return s.ctx }

func FromContext(ctx context.Context) *Instance {
	instance, _ := session.InstanceFromContext(ctx).(*Instance)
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

func (s *Instance) IsRunning() bool { return s.running.Load() }

func (s *Instance) DNS() dnstypes.Client               { return s.DNSClient }
func (s *Instance) Router() *router.Router             { return s.Routing }
func (s *Instance) OutboundManager() *outbound.Manager { return s.Outbound }
func (s *Instance) Logger() *log.Instance              { return s.Log }

// RoutingDispatcher preserves a nil dispatcher for configurations without one.
func (s *Instance) RoutingDispatcher() routing.Dispatcher {
	if s.Dispatcher == nil {
		return nil
	}
	return s.Dispatcher
}

// Start starts the instance and its components. An instance can be started only once.
//
// xray:api:stable
func (s *Instance) Start() error {
	s.statusLock.Lock()
	defer s.statusLock.Unlock()

	s.running.Store(true)
	for _, component := range s.components {
		if err := component.Start(); err != nil {
			return err
		}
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
	s.statusLock.Lock()
	defer s.statusLock.Unlock()

	s.running.Store(false)
	if s.cancel != nil {
		s.cancel()
	}
	var errs []error
	for i := len(s.components) - 1; i >= 0; i-- {
		errs = append(errs, s.components[i].Close())
	}
	return errors.Combine(errs...)
}
