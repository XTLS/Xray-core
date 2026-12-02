package core

import (
	"context"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"

	apiconfig "github.com/xtls/xray-core/app/api/config"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/app/dns/localdns"
	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/geodata"
	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/metrics"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/observatory/burst"
	appoutbound "github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/app/version"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
)

type (
	Config                = configpb.Config
	InboundHandlerConfig  = configpb.InboundHandlerConfig
	OutboundHandlerConfig = configpb.OutboundHandlerConfig
)

// Server is an instance of Xray. At any time, there must be at most one Server instance running.
type Server interface {
	common.Runnable
}

// Instance owns the application components of an Xray server.
type Instance struct {
	ctx        context.Context
	statusLock sync.Mutex
	running    atomic.Bool
	components []common.Runnable

	inbound    *inbound.Manager
	outbound   *outbound.Manager
	dispatcher *dispatcher.DefaultDispatcher
	router     *router.Router
	policy     *policy.Instance
	stats      *stats.Instance
	dns        dnstypes.Client
	fakeDNS    dnstypes.FakeDNSEngine
	observer   observatory.Observatory
	logger     *log.Instance
}

func (s *Instance) IsRunning() bool { return s.running.Load() }

func (s *Instance) DNS() dnstypes.Client               { return s.dns }
func (s *Instance) Router() *router.Router             { return s.router }
func (s *Instance) InboundManager() *inbound.Manager   { return s.inbound }
func (s *Instance) OutboundManager() *outbound.Manager { return s.outbound }
func (s *Instance) Policy() *policy.Instance           { return s.policy }
func (s *Instance) Stats() *stats.Instance             { return s.stats }
func (s *Instance) Observatory() observatory.Observatory {
	return s.observer
}
func (s *Instance) Logger() *log.Instance              { return s.logger }
func (s *Instance) ListComponents() []common.Runnable  { return slices.Clone(s.components) }

// NewAPIServer is registered by app/api to construct the management API server.
var NewAPIServer func(ctx context.Context, cfg *apiconfig.Config, instance *Instance) (common.Runnable, error)

func (s *Instance) proxyDependencies() proxy.Dependencies {
	var dispatch routing.Dispatcher
	if s.dispatcher != nil {
		dispatch = s.dispatcher
	}
	return proxy.Dependencies{
		Policy: s.policy, Stats: s.stats, DNS: s.dns, FakeDNS: s.fakeDNS,
		Router: s.router, Dispatcher: dispatch, Outbound: s.outbound, Observatory: s.observer,
	}
}

func (s *Instance) NewInboundHandler(config *InboundHandlerConfig) (*inbound.AlwaysOnInboundHandler, error) {
	if s.dispatcher == nil {
		return nil, errors.New("inbound handler requires a dispatcher")
	}
	return inbound.NewHandler(s.ctx, config, s.proxyDependencies(), NewInboundProxy)
}

func (s *Instance) NewOutboundHandler(config *OutboundHandlerConfig) (appoutbound.Handler, error) {
	return outbound.NewHandler(s.ctx, config, s.proxyDependencies(), NewOutboundProxy)
}

func AddInboundHandler(server *Instance, config *InboundHandlerConfig) error {
	handler, err := server.NewInboundHandler(config)
	if err != nil {
		return err
	}
	return server.inbound.AddHandler(server.ctx, handler)
}

func AddOutboundHandler(server *Instance, config *OutboundHandlerConfig) error {
	handler, err := server.NewOutboundHandler(config)
	if err != nil {
		return err
	}
	return server.outbound.AddHandler(server.ctx, handler)
}

type appConfig struct {
	log         *log.Config
	version     *version.Config
	policy      *policy.Config
	stats       *stats.Config
	inbound     *proxyman.InboundConfig
	outbound    *proxyman.OutboundConfig
	dispatcher  *dispatcher.Config
	dns         *dns.Config
	fakeDNS     *fakedns.FakeDnsPool
	fakePools   *fakedns.FakeDnsPoolMulti
	router      *router.Config
	observer    *observatory.Config
	burst       *burst.Config
	preferBurst bool
	geodata     *geodata.Config
	metrics     *metrics.Config
	api         *apiconfig.Config
}

func decodeApps(config *Config) (appConfig, error) {
	var apps appConfig
	seen := make(map[reflect.Type]bool, len(config.App))
	for _, cfg := range config.App {
		if cfg == nil {
			continue
		}
		typ := reflect.TypeOf(cfg)
		if seen[typ] {
			return apps, errors.New("duplicate app configuration: ", typ)
		}
		seen[typ] = true
		switch cfg := cfg.(type) {
		case *log.Config:
			apps.log = cfg
		case *version.Config:
			apps.version = cfg
		case *policy.Config:
			apps.policy = cfg
		case *stats.Config:
			apps.stats = cfg
		case *proxyman.InboundConfig:
			apps.inbound = cfg
		case *proxyman.OutboundConfig:
			apps.outbound = cfg
		case *dispatcher.Config:
			apps.dispatcher = cfg
		case *dns.Config:
			apps.dns = cfg
		case *fakedns.FakeDnsPool:
			apps.fakeDNS = cfg
		case *fakedns.FakeDnsPoolMulti:
			apps.fakePools = cfg
		case *router.Config:
			apps.router = cfg
		case *observatory.Config:
			apps.observer = cfg
		case *burst.Config:
			apps.preferBurst = apps.observer == nil
			apps.burst = cfg
		case *geodata.Config:
			apps.geodata = cfg
		case *metrics.Config:
			apps.metrics = cfg
		case *apiconfig.Config:
			apps.api = cfg
		default:
			return apps, errors.New("unsupported app configuration: ", typ)
		}
	}
	if apps.fakeDNS != nil && apps.fakePools != nil {
		return apps, errors.New("duplicate FakeDNS configuration")
	}
	return apps, nil
}

// New creates an Xray instance from config. Call Start to begin serving traffic.
func New(config *Config) (*Instance, error) {
	return NewWithContext(context.Background(), config)
}

func NewWithContext(ctx context.Context, config *Config) (*Instance, error) {
	if err := platform.ReloadEnvSettings(); err != nil {
		return nil, errors.New("failed to reload environment settings").Base(err)
	}
	apps, err := decodeApps(config)
	if err != nil {
		return nil, err
	}
	s := new(Instance)
	s.ctx = s.withContext(ctx)
	if err := s.initInstanceWithConfig(apps, config); err != nil {
		if closeErr := s.Close(); closeErr != nil {
			return nil, errors.Combine(err, closeErr)
		}
		return nil, err
	}
	return s, nil
}

func (s *Instance) initInstanceWithConfig(apps appConfig, config *Config) error {
	ctx := s.ctx
	var err error
	if apps.version != nil {
		if _, err := version.New(ctx, apps.version); err != nil {
			return err
		}
	}
	if apps.log != nil {
		s.logger, err = log.New(ctx, apps.log)
		if err != nil {
			return err
		}
		s.components = append(s.components, s.logger)
	}
	s.policy = new(policy.Instance)
	if apps.policy != nil {
		s.policy, err = policy.New(ctx, apps.policy)
		if err != nil {
			return err
		}
	}
	s.stats = new(stats.Instance)
	if apps.stats != nil {
		s.stats, err = stats.NewManager(ctx, apps.stats)
		if err != nil {
			return err
		}
	}
	s.components = append(s.components, s.policy, s.stats)

	switch {
	case apps.fakeDNS != nil:
		holder, err := fakedns.NewFakeDNSHolderConfigOnly(apps.fakeDNS)
		if err != nil {
			return err
		}
		s.fakeDNS = holder
		s.components = append(s.components, holder)
	case apps.fakePools != nil:
		holder, err := fakedns.NewFakeDNSHolderMulti(apps.fakePools)
		if err != nil {
			return err
		}
		s.fakeDNS = holder
		s.components = append(s.components, holder)
	}

	s.inbound, err = inbound.New(ctx, apps.inbound)
	if err != nil {
		return err
	}
	s.outbound, err = outbound.New(ctx, apps.outbound)
	if err != nil {
		return err
	}
	var dispatch routing.Dispatcher
	if apps.dispatcher != nil {
		s.dispatcher = new(dispatcher.DefaultDispatcher)
		dispatch = s.dispatcher
	}
	if dispatch == nil && (apps.router != nil || apps.observer != nil || apps.burst != nil) {
		return errors.New("routing and observatory configuration require a dispatcher")
	}

	if apps.dns != nil {
		client, err := dns.New(ctx, apps.dns, dispatch, s.fakeDNS)
		if err != nil {
			return err
		}
		s.dns = client
		s.components = append(s.components, client)
	} else {
		s.dns = localdns.New()
	}

	var observers []common.Runnable
	if apps.observer != nil {
		component := observatory.New(ctx, apps.observer, s.outbound, dispatch)
		s.observer = component
		observers = append(observers, component)
	}
	if apps.burst != nil {
		component := burst.New(ctx, apps.burst, s.outbound, dispatch)
		observers = append(observers, component)
		// When both are configured, the first supplies observations to consumers.
		if apps.preferBurst {
			s.observer = component
		}
	}

	s.router = new(router.Router)
	s.components = append(s.components, s.router)
	if apps.router != nil {
		if err := s.router.Init(ctx, apps.router, s.dns, s.outbound, s.observer); err != nil {
			return err
		}
	}
	if s.dispatcher != nil {
		s.dispatcher.Init(s.outbound, s.router, s.policy, s.stats, s.fakeDNS)
		s.components = append(s.components, s.dispatcher)
	}

	s.components = append(s.components, s.outbound)
	if apps.metrics != nil {
		handler := metrics.NewMetricsHandler(apps.metrics, s.outbound, s.stats, s.observer)
		s.components = append(s.components, handler)
	}
	if apps.api != nil {
		if NewAPIServer == nil {
			return errors.New("API server package is not registered")
		}
		server, err := NewAPIServer(ctx, apps.api, s)
		if err != nil {
			return err
		}
		s.components = append(s.components, server)
	}
	s.components = append(s.components, observers...)
	if apps.geodata != nil {
		g, err := geodata.New(ctx, apps.geodata, dispatch)
		if err != nil {
			return err
		}
		s.components = append(s.components, g)
	}
	s.components = append(s.components, s.inbound)

	internet.InitSystemDialer(s.dns, s.outbound)
	for _, cfg := range config.Inbound {
		if err := AddInboundHandler(s, cfg); err != nil {
			return err
		}
	}
	for _, cfg := range config.Outbound {
		if err := AddOutboundHandler(s, cfg); err != nil {
			return err
		}
	}
	return nil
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
	errors.LogWarning(s.ctx, "Xray ", Version(), " started")
	return nil
}

// Close shuts down the instance in reverse startup order.
func (s *Instance) Close() error {
	s.statusLock.Lock()
	defer s.statusLock.Unlock()

	s.running.Store(false)
	var errs []error
	for i := len(s.components) - 1; i >= 0; i-- {
		errs = append(errs, s.components[i].Close())
	}
	return errors.Combine(errs...)
}
