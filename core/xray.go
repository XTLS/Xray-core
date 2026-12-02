package core

import (
	"context"
	"reflect"

	apiconfig "github.com/xtls/xray-core/app/api/config"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/app/dns/localdns"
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
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/app/version"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core/configpb"
	xruntime "github.com/xtls/xray-core/core/runtime"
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

// Instance is the running Xray server assembled by this package.
type Instance = xruntime.Instance

// NewAPIServer is registered by app/api to construct the management API server.
var NewAPIServer func(ctx context.Context, cfg *apiconfig.Config, instance *Instance) (common.Runnable, error)

func NewInboundHandler(server *Instance, config *InboundHandlerConfig) (*inbound.AlwaysOnInboundHandler, error) {
	if server.Dispatcher == nil {
		return nil, errors.New("inbound handler requires a dispatcher")
	}
	return inbound.NewHandler(server.Ctx, config, server.Policy, server.Stats, server.Dispatcher, NewInboundProxy)
}

func NewOutboundHandler(server *Instance, config *OutboundHandlerConfig) (appoutbound.Handler, error) {
	return outbound.NewHandler(server.Ctx, config, server.Policy, server.Stats, NewOutboundProxy)
}

func AddInboundHandler(server *Instance, config *InboundHandlerConfig) error {
	handler, err := NewInboundHandler(server, config)
	if err != nil {
		return err
	}
	return server.Inbound.AddHandler(server.Ctx, handler)
}

func AddOutboundHandler(server *Instance, config *OutboundHandlerConfig) error {
	handler, err := NewOutboundHandler(server, config)
	if err != nil {
		return err
	}
	if err := server.Outbound.AddHandler(server.Ctx, handler); err != nil {
		return errors.Combine(err, handler.Close())
	}
	return nil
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
	s := xruntime.NewInstance(ctx)
	if err := initInstanceWithConfig(s, apps, config); err != nil {
		if closeErr := s.Close(); closeErr != nil {
			return nil, errors.Combine(err, closeErr)
		}
		return nil, err
	}
	// Wait until the component list is complete before enabling automatic teardown.
	context.AfterFunc(s.Ctx, func() { _ = s.Close() })
	return s, nil
}

func initInstanceWithConfig(s *Instance, apps appConfig, config *Config) error {
	ctx := s.Ctx
	s.AddInbound = func(c *InboundHandlerConfig) error { return AddInboundHandler(s, c) }
	s.AddOutbound = func(c *OutboundHandlerConfig) error { return AddOutboundHandler(s, c) }
	var err error
	if apps.version != nil {
		if _, err := version.New(ctx, apps.version); err != nil {
			return err
		}
	}
	if apps.log != nil {
		s.Logger, err = log.New(ctx, apps.log)
		if err != nil {
			return err
		}
		s.AddComponents(s.Logger)
	}
	s.Policy = new(policy.Instance)
	if apps.policy != nil {
		s.Policy, err = policy.New(ctx, apps.policy)
		if err != nil {
			return err
		}
	}
	s.Stats = new(stats.Instance)
	if apps.stats != nil {
		s.Stats, err = stats.NewManager(ctx, apps.stats)
		if err != nil {
			return err
		}
	}
	s.AddComponents(s.Policy, s.Stats)

	switch {
	case apps.fakeDNS != nil:
		holder, err := fakedns.NewFakeDNSHolderConfigOnly(apps.fakeDNS)
		if err != nil {
			return err
		}
		s.FakeDNS = holder
		s.AddComponents(holder)
	case apps.fakePools != nil:
		holder, err := fakedns.NewFakeDNSHolderMulti(apps.fakePools)
		if err != nil {
			return err
		}
		s.FakeDNS = holder
		s.AddComponents(holder)
	}

	s.Inbound, err = inbound.New(ctx, apps.inbound)
	if err != nil {
		return err
	}
	s.Outbound, err = outbound.New(ctx, apps.outbound)
	if err != nil {
		return err
	}
	var dispatch *dispatcher.DefaultDispatcher
	if apps.dispatcher != nil {
		dispatch = new(dispatcher.DefaultDispatcher)
		s.Dispatcher = dispatch
	}
	if dispatch == nil && (apps.router != nil || apps.observer != nil || apps.burst != nil) {
		return errors.New("routing and observatory configuration require a dispatcher")
	}

	if apps.dns != nil {
		client, err := dns.New(ctx, apps.dns, s.Dispatcher, s.FakeDNS)
		if err != nil {
			return err
		}
		s.DNS = client
		s.AddComponents(client)
	} else {
		s.DNS = localdns.New()
	}

	var observers []common.Runnable
	if apps.observer != nil {
		component := observatory.New(ctx, apps.observer, s.Outbound, s.Dispatcher)
		s.Observatory = component
		observers = append(observers, component)
	}
	if apps.burst != nil {
		component := burst.New(ctx, apps.burst, s.Outbound, s.Dispatcher)
		observers = append(observers, component)
		// When both are configured, the first supplies observations to consumers.
		if apps.preferBurst {
			s.Observatory = component
		}
	}

	s.Router = new(router.Router)
	s.AddComponents(s.Router)
	if apps.router != nil {
		if err := s.Router.Init(ctx, apps.router, s.DNS, s.Outbound, s.Observatory); err != nil {
			return err
		}
	}
	if dispatch != nil {
		dispatch.Init(s.Outbound, s.Router, s.Policy, s.Stats, s.FakeDNS)
		s.AddComponents(dispatch)
	}

	s.AddComponents(s.Outbound)
	if apps.metrics != nil {
		handler := metrics.NewMetricsHandler(ctx, apps.metrics, s.Outbound, s.Stats, s.Observatory)
		s.AddComponents(handler)
	}
	if apps.api != nil {
		if NewAPIServer == nil {
			return errors.New("API server package is not registered")
		}
		server, err := NewAPIServer(ctx, apps.api, s)
		if err != nil {
			return err
		}
		s.AddComponents(server)
	}
	s.AddComponents(observers...)
	if apps.geodata != nil {
		g, err := geodata.New(ctx, apps.geodata, s.Dispatcher)
		if err != nil {
			return err
		}
		s.AddComponents(g)
	}
	s.AddComponents(s.Inbound)

	internet.InitSystemDialer(s.DNS, s.Outbound)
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
