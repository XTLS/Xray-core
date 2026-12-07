package router

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sort"
	"strconv"
	"time"

	routingdns "github.com/xtls/xray-core/features/routing/dns"

	"github.com/xtls/xray-core/features/routing"
)

type RuleSummary struct {
	RuleTag     string   `json:"ruleTag"`
	TargetTag   string   `json:"targetTag,omitempty"`
	BalancerTag string   `json:"balancerTag,omitempty"`
	Conditions  []string `json:"conditions"`
}

func (r *Router) RuleSummaries() []RuleSummary {
	rules := r.table.Load().rules
	result := make([]RuleSummary, 0, len(rules))
	for _, rule := range rules {
		summary := rule.summary
		summary.Conditions = slices.Clone(summary.Conditions)
		result = append(result, summary)
	}
	return result
}

func summarizeRule(c *RoutingRule) RuleSummary {
	conditions := make([]string, 0)
	for _, field := range []struct {
		name string
		set  bool
	}{
		{"domain", len(c.Domain) > 0},
		{"ip", len(c.Ip) > 0},
		{"port", c.PortList != nil},
		{"network", len(c.Networks) > 0},
		{"sourceIP", len(c.SourceIp) > 0},
		{"sourcePort", c.SourcePortList != nil},
		{"localIP", len(c.LocalIp) > 0},
		{"localPort", c.LocalPortList != nil},
		{"user", len(c.UserEmail) > 0},
		{"inboundTag", len(c.InboundTag) > 0},
		{"protocol", len(c.Protocol) > 0},
		{"attrs", len(c.Attributes) > 0},
		{"vlessRoute", c.VlessRouteList != nil},
		{"process", len(c.Process) > 0},
		{"localOS", len(c.LocalOs) > 0},
	} {
		if field.set {
			conditions = append(conditions, field.name)
		}
	}
	return RuleSummary{c.RuleTag, c.GetTag(), c.GetBalancingTag(), conditions}
}

type BalancerSummary struct {
	Tag              string   `json:"tag"`
	Strategy         string   `json:"strategy"`
	Selectors        []string `json:"selectors"`
	Candidates       []string `json:"candidates"`
	PrincipleTargets []string `json:"principleTargets"`
	FallbackTag      string   `json:"fallbackTag"`
	Override         string   `json:"override"`
}

func (b *Balancer) summary() BalancerSummary {
	candidates, _ := b.SelectOutbounds()
	principle := []string{}
	if strategy, ok := b.strategy.(BalancingPrincipleTarget); ok {
		for _, tag := range strategy.GetPrincipleTarget(candidates) {
			if tag != "" {
				principle = append(principle, tag)
			}
		}
	}
	strategy := b.strategyName
	if strategy == "" {
		strategy = "random"
	}
	return BalancerSummary{b.tag, strategy, slices.Clone(b.selectors), append([]string{}, candidates...), principle, b.fallbackTag, b.override.Get()}
}

func (r *Router) BalancerSummaries() []BalancerSummary {
	balancers := r.table.Load().balancers
	result := make([]BalancerSummary, 0, len(balancers))
	for _, balancer := range balancers {
		result = append(result, balancer.summary())
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Tag < result[j].Tag })
	return result
}

func (r *Router) BalancerSummary(tag string) (BalancerSummary, bool) {
	balancer := r.table.Load().balancers[tag]
	if balancer == nil {
		return BalancerSummary{}, false
	}
	return balancer.summary(), true
}

type RoutingEvent struct {
	Time        time.Time `json:"time"`
	InboundTag  string    `json:"inboundTag"`
	Source      string    `json:"source"`
	Target      string    `json:"target"`
	RuleTag     string    `json:"ruleTag"`
	OutboundTag string    `json:"outboundTag"`
}

func (r *Router) publishRoute(original routing.Context, route routing.Route) {
	events := r.events.Load()
	if events == nil {
		return
	}
	source, target := "", route.GetTargetDomain()
	if ips := route.GetSourceIPs(); len(ips) != 0 {
		source = ips[0].String()
	}
	if target == "" {
		if ips := original.GetTargetIPs(); len(ips) != 0 {
			target = ips[0].String()
		}
	}
	if source != "" {
		source = net.JoinHostPort(source, strconv.Itoa(int(route.GetSourcePort())))
	}
	if target != "" {
		target = net.JoinHostPort(target, strconv.Itoa(int(route.GetTargetPort())))
	}
	events.channel.Publish(context.Background(), RoutingEvent{
		time.Now().UTC(), route.GetInboundTag(), source, target, route.GetRuleTag(), route.GetOutboundTag(),
	})
}

// ResolvedIPs reports the addresses already looked up while evaluating rules.
func (r *Route) ResolvedIPs() []net.IP {
	if ctx, ok := r.Context.(*routingdns.ResolvableContext); ok {
		return ctx.ResolvedIPs()
	}
	return nil
}

var ErrBalancerNotFound = errors.New("balancer not found")

type BalancerReference struct{ RuleTag string }

func (e BalancerReference) Error() string {
	return fmt.Sprintf("routing rule %q references this balancer", e.RuleTag)
}

func (r *Router) UpsertBalancer(config *BalancingRule) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.script != nil {
		return ErrScriptRouting
	}
	b, err := config.Build(r.ohm, r.dispatcher)
	if err != nil {
		return err
	}
	b.InjectContext(r.ctx)
	balancers := maps.Clone(r.table.Load().balancers)
	balancers[config.Tag] = b
	rules := slices.Clone(r.table.Load().rules)
	for i, rule := range rules {
		if rule.summary.BalancerTag == config.Tag {
			copy := *rule
			copy.Balancer = b
			rules[i] = &copy
		}
	}
	r.table.Store(&routingTable{rules: rules, balancers: balancers})
	return nil
}

func (r *Router) DeleteBalancer(tag string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.script != nil {
		return ErrScriptRouting
	}
	old := r.table.Load().balancers
	if old[tag] == nil {
		return ErrBalancerNotFound
	}
	for _, rule := range r.table.Load().rules {
		if rule.summary.BalancerTag == tag {
			return BalancerReference{rule.RuleTag}
		}
	}
	balancers := maps.Clone(old)
	delete(balancers, tag)
	r.table.Store(&routingTable{rules: r.table.Load().rules, balancers: balancers})
	return nil
}

func (r *Router) OutboundReference(tag string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rule := range r.table.Load().rules {
		if rule.Tag == tag {
			return fmt.Sprintf("routing rule %q references this outbound", rule.RuleTag)
		}
	}
	for name, balancer := range r.table.Load().balancers {
		if balancer.fallbackTag == tag {
			return fmt.Sprintf("balancer %q references this outbound as its fallbackTag", name)
		}
		if balancer.override.Get() == tag {
			return fmt.Sprintf("balancer %q references this outbound as its override", name)
		}
	}
	return ""
}
