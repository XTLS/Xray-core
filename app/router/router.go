package router

import (
	"context"
	stderrors "errors"
	"maps"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_dns "github.com/xtls/xray-core/features/routing/dns"
	"github.com/xtls/xray-core/features/stats"
)

// Router is an implementation of routing.Router.
type Router struct {
	domainStrategy Config_DomainStrategy
	table          atomic.Pointer[routingTable]
	script         *scriptEngine
	dns            dns.Client

	ctx        context.Context
	ohm        outbound.Manager
	dispatcher routing.Dispatcher
	mu         sync.Mutex
	events     atomic.Pointer[routeEvents]
}

type routingTable struct {
	rules     []*Rule
	balancers map[string]*Balancer
}

// Route is an implementation of routing.Route.
type Route struct {
	routing.Context
	outboundGroupTags []string
	outboundTag       string
	ruleTag           string
}

// Init initializes the Router.
func (r *Router) Init(ctx context.Context, config *Config, d dns.Client, ohm outbound.Manager, dispatcher routing.Dispatcher) error {
	r.domainStrategy = config.DomainStrategy
	r.dns = d
	r.ctx = ctx
	r.ohm = ohm
	r.dispatcher = dispatcher

	if config.Script != "" {
		script, err := newScriptEngine(config.Script)
		if err != nil {
			return errors.New("failed to prepare routing script").Base(err)
		}
		r.script = script
	}

	r.table.Store(&routingTable{})
	return r.ReloadRules(config, false)
}

var (
	ErrRuleExists    = stderrors.New("duplicate rule tag")
	ErrRuleNotFound  = stderrors.New("rule not found")
	ErrScriptRouting = stderrors.New("operation requires declarative routing rules")
)

// PickRoute implements routing.Router.
func (r *Router) PickRoute(ctx routing.Context) (routing.Route, error) {
	var route routing.Route
	var err error
	if r.script != nil {
		route, err = r.script.pickRoute(ctx)
	} else {
		route, err = r.pickRoute(ctx, false)
	}
	if err == nil {
		r.publishRoute(ctx, route)
	}
	return route, err
}

type routeTestContext struct{ routing.Context }

func (routeTestContext) GetSkipDNSResolve() bool { return true }

// TestRoute simulates forwarding without publishing events, firing webhooks,
// or advancing the balancer's selection state.
func (r *Router) TestRoute(ctx routing.Context, resolveDNS bool) (routing.Route, error) {
	if r.script != nil {
		return nil, ErrScriptRouting
	}
	if !resolveDNS {
		ctx = routeTestContext{ctx}
	}
	return r.pickRoute(ctx, true)
}

func (r *Router) pickRoute(ctx routing.Context, test bool) (routing.Route, error) {
	originalCtx := ctx
	rule, ctx, err := r.pickRouteInternal(ctx)
	if err != nil {
		return nil, err
	}
	tag := rule.Tag
	var groups []string
	if rule.Balancer != nil {
		tag, err = rule.Balancer.pickOutbound(test)
		if err != nil {
			return nil, err
		}
		groups = []string{rule.Balancer.tag}
	}
	if !test && rule.Webhook != nil {
		rule.Webhook.Fire(originalCtx, tag)
	}
	return &Route{Context: ctx, outboundTag: tag, ruleTag: rule.RuleTag, outboundGroupTags: groups}, nil
}

type routeEvents struct {
	channel stats.Channel
}

// SetRoutingChannel sets the optional destination for successful routing decisions.
func (r *Router) SetRoutingChannel(channel stats.Channel) {
	if channel == nil {
		r.events.Store(nil)
		return
	}
	r.events.Store(&routeEvents{channel: channel})
}

// AddRule implements routing.Router.
func (r *Router) AddRule(config interface{}, shouldAppend bool) error {
	if c, ok := config.(*Config); ok {
		return r.ReloadRules(c, shouldAppend)
	}
	return errors.New("AddRule: config type error")
}

func (r *Router) ReloadRules(config *Config, shouldAppend bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.updateRules(config, shouldAppend, false, shouldAppend)
}

// ReplaceRules atomically installs a new rule table, keeping the live balancers.
func (r *Router) ReplaceRules(rules []*RoutingRule) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.script != nil {
		return ErrScriptRouting
	}
	return r.updateRules(&Config{Rule: rules}, false, false, true)
}

// ReplaceRulesAndBalancers installs a new routing table with its balancers.
func (r *Router) ReplaceRulesAndBalancers(config *Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.script != nil {
		return ErrScriptRouting
	}
	return r.updateRules(config, false, false, false)
}

// InsertRules adds rules at either end of the live table.
func (r *Router) InsertRules(rules []*RoutingRule, appendRules bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.script != nil {
		return ErrScriptRouting
	}
	return r.updateRules(&Config{Rule: rules}, true, !appendRules, true)
}

func (r *Router) updateRules(config *Config, keepRules, prepend, keepBalancers bool) error {
	oldRules := r.table.Load().rules
	balancers := make(map[string]*Balancer)
	if keepBalancers {
		maps.Copy(balancers, r.table.Load().balancers)
	}

	for _, rule := range config.BalancingRule {
		if _, found := balancers[rule.Tag]; found {
			return errors.New("duplicate balancer tag")
		}
		balancer, err := rule.Build(r.ohm, r.dispatcher)
		if err != nil {
			return err
		}
		balancer.InjectContext(r.ctx)
		balancers[rule.Tag] = balancer
	}

	existing := make(map[string]bool, len(oldRules)+len(config.Rule))
	if keepRules {
		for _, rule := range oldRules {
			existing[rule.RuleTag] = true
		}
	}
	var added []*Rule
	installed := false
	defer func() {
		if !installed {
			closeWebhooks(added)
		}
	}()
	for _, rule := range config.Rule {
		if rule.RuleTag != "" && existing[rule.RuleTag] {
			return ErrRuleExists
		}
		existing[rule.RuleTag] = true
		cond, err := rule.BuildCondition()
		if err != nil {
			return err
		}
		rr := &Rule{Condition: cond, Tag: rule.GetTag(), RuleTag: rule.RuleTag, summary: summarizeRule(rule)}
		if tag := rule.GetBalancingTag(); tag != "" {
			rr.Balancer = balancers[tag]
			if rr.Balancer == nil {
				return errors.New("balancer ", tag, " not found")
			}
		}
		if wh := rule.GetWebhook(); wh != nil {
			rr.Webhook, err = NewWebhookNotifier(wh)
			if err != nil {
				return err
			}
		}
		added = append(added, rr)
	}

	newRules := added
	if keepRules {
		newRules = make([]*Rule, 0, len(oldRules)+len(added))
		if prepend {
			newRules = append(newRules, added...)
			newRules = append(newRules, oldRules...)
		} else {
			newRules = append(newRules, oldRules...)
			newRules = append(newRules, added...)
		}
	}
	r.table.Store(&routingTable{rules: newRules, balancers: balancers})
	installed = true
	if !keepRules {
		closeWebhooks(oldRules)
	}
	return nil
}

// RemoveRule implements routing.Router.
func (r *Router) RemoveRule(tag string) error {
	if tag == "" {
		return errors.New("empty tag name!")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	oldRules := r.table.Load().rules
	newRules := make([]*Rule, 0, len(oldRules))
	var removed []*Rule
	for _, rule := range oldRules {
		if rule.RuleTag != tag {
			newRules = append(newRules, rule)
		} else {
			removed = append(removed, rule)
		}
	}
	if len(removed) == 0 {
		return ErrRuleNotFound
	}
	r.table.Store(&routingTable{rules: newRules, balancers: r.table.Load().balancers})
	closeWebhooks(removed)
	return nil
}

// ListRule implements routing.Router
func (r *Router) ListRule() []routing.Route {
	rules := r.table.Load().rules
	ruleList := make([]routing.Route, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, &Route{
			outboundTag: rule.Tag,
			ruleTag:     rule.RuleTag,
		})
	}
	return ruleList
}

func (r *Router) pickRouteInternal(ctx routing.Context) (*Rule, routing.Context, error) {
	// SkipDNSResolve is set from DNS module.
	// the DOH remote server maybe a domain name,
	// this prevents cycle resolving dead loop
	skipDNSResolve := ctx.GetSkipDNSResolve()

	if r.domainStrategy == Config_IpOnDemand && !skipDNSResolve {
		ctx = routing_dns.ContextWithDNSClient(ctx, r.dns)
	}

	rules := r.table.Load().rules

	for _, rule := range rules {
		if rule.Apply(ctx) {
			return rule, ctx, nil
		}
	}

	if r.domainStrategy != Config_IpIfNonMatch || len(ctx.GetTargetDomain()) == 0 || skipDNSResolve {
		return nil, ctx, common.ErrNoClue
	}

	ctx = routing_dns.ContextWithDNSClient(ctx, r.dns)

	// Try applying rules again if we have IPs.
	for _, rule := range rules {
		if rule.Apply(ctx) {
			return rule, ctx, nil
		}
	}

	return nil, ctx, common.ErrNoClue
}

// Start implements common.Runnable.
func (r *Router) Start() error {
	if r.script != nil {
		if err := r.script.start(r); err != nil {
			return errors.New("failed to initialize routing script").Base(err)
		}
	}
	return nil
}

// closeWebhooks closes all webhook notifiers in the given rule set.
func closeWebhooks(rules []*Rule) {
	for _, rule := range rules {
		if rule.Webhook != nil {
			rule.Webhook.Close()
		}
	}
}

// Close implements common.Closable.
func (r *Router) Close() error {
	if r.script != nil {
		r.script.close()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	closeWebhooks(r.table.Load().rules)
	return nil
}

// Type implements common.HasType.
func (*Router) Type() interface{} {
	return routing.RouterType()
}

// GetOutboundGroupTags implements routing.Route.
func (r *Route) GetOutboundGroupTags() []string {
	return r.outboundGroupTags
}

// GetOutboundTag implements routing.Route.
func (r *Route) GetOutboundTag() string {
	return r.outboundTag
}

func (r *Route) GetRuleTag() string {
	return r.ruleTag
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		r := new(Router)
		if err := core.RequireFeatures(ctx, func(d dns.Client, ohm outbound.Manager, dispatcher routing.Dispatcher) error {
			return r.Init(ctx, config.(*Config), d, ohm, dispatcher)
		}); err != nil {
			return nil, err
		}
		return r, nil
	}))
}
