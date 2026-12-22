package router

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
)

type Config_DomainStrategy int32

const (
	// Use domain as is.
	Config_AsIs Config_DomainStrategy = 0
	// Resolve to IP if the domain doesn't match any rules.
	Config_IpIfNonMatch Config_DomainStrategy = 2
	// Resolve to IP if any rule requires IP matching.
	Config_IpOnDemand Config_DomainStrategy = 3
)

func (x Config_DomainStrategy) String() string {
	switch x {
	case Config_AsIs:
		return "AsIs"
	case Config_IpIfNonMatch:
		return "IpIfNonMatch"
	case Config_IpOnDemand:
		return "IpOnDemand"
	default:
		return strconv.Itoa(int(x))
	}
}

type RoutingRule struct {
	// TargetTag is either *RoutingRule_Tag or *RoutingRule_BalancingTag.
	TargetTag isRoutingRule_TargetTag `json:"targetTag,omitempty"`
	RuleTag   string                  `json:"ruleTag,omitempty"`
	// List of domains for target domain matching.
	Domain []*geodata.DomainRule `json:"domain,omitempty"`
	// List of IPs for target IP address matching.
	Ip []*geodata.IPRule `json:"ip,omitempty"`
	// List of ports for target port matching.
	PortList *net.PortList `json:"portList,omitempty"`
	// List of networks for matching.
	Networks []net.Network `json:"networks,omitempty"`
	// List of IPs for source IP address matching.
	SourceIp []*geodata.IPRule `json:"sourceIp,omitempty"`
	// List of ports for source port matching.
	SourcePortList *net.PortList     `json:"sourcePortList,omitempty"`
	UserEmail      []string          `json:"userEmail,omitempty"`
	InboundTag     []string          `json:"inboundTag,omitempty"`
	Protocol       []string          `json:"protocol,omitempty"`
	Attributes     map[string]string `json:"attributes,omitempty"`
	// List of IPs for local IP address matching.
	LocalIp []*geodata.IPRule `json:"localIp,omitempty"`
	// List of ports for local port matching.
	LocalPortList  *net.PortList  `json:"localPortList,omitempty"`
	VlessRouteList *net.PortList  `json:"vlessRouteList,omitempty"`
	Process        []string       `json:"process,omitempty"`
	Webhook        *WebhookConfig `json:"webhook,omitempty"`
	// List of operating systems for matching the one Xray itself is running on.
	LocalOs []string `json:"localOs,omitempty"`
}

func (x *RoutingRule) GetTag() string {
	if x != nil {
		if x, ok := x.TargetTag.(*RoutingRule_Tag); ok {
			return x.Tag
		}
	}
	return ""
}

func (x *RoutingRule) GetBalancingTag() string {
	if x != nil {
		if x, ok := x.TargetTag.(*RoutingRule_BalancingTag); ok {
			return x.BalancingTag
		}
	}
	return ""
}

func (x *RoutingRule) GetRuleTag() string {
	if x != nil {
		return x.RuleTag
	}
	return ""
}

func (x *RoutingRule) GetWebhook() *WebhookConfig {
	if x != nil {
		return x.Webhook
	}
	return nil
}

type isRoutingRule_TargetTag interface {
	isRoutingRule_TargetTag()
}

type RoutingRule_Tag struct {
	// Tag of outbound that this rule is pointing to.
	Tag string `json:"tag,omitempty"`
}

type RoutingRule_BalancingTag struct {
	// Tag of routing balancer.
	BalancingTag string `json:"balancingTag,omitempty"`
}

func (*RoutingRule_Tag) isRoutingRule_TargetTag() {}

func (*RoutingRule_BalancingTag) isRoutingRule_TargetTag() {}

type WebhookConfig struct {
	Url           string            `json:"url,omitempty"`
	Deduplication uint32            `json:"deduplication,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
}

type BalancingRule struct {
	Tag              string      `json:"tag,omitempty"`
	OutboundSelector []string    `json:"outboundSelector,omitempty"`
	Strategy         string      `json:"strategy,omitempty"`
	StrategySettings interface{} `json:"strategySettings,omitempty"`
	FallbackTag      string      `json:"fallbackTag,omitempty"`
}

type StrategyWeight struct {
	Regexp bool    `json:"regexp,omitempty"`
	Match  string  `json:"match,omitempty"`
	Value  float32 `json:"value,omitempty"`
}

type StrategyLeastLoadConfig struct {
	// weight settings
	Costs []*StrategyWeight `json:"costs,omitempty"`
	// RTT baselines for selecting, int64 values of time.Duration
	Baselines []int64 `json:"baselines,omitempty"`
	// expected nodes count to select
	Expected int32 `json:"expected,omitempty"`
	// max acceptable rtt, filter away high delay nodes. default 0
	MaxRTT int64 `json:"maxRTT,omitempty"`
	// acceptable failure rate
	Tolerance float32 `json:"tolerance,omitempty"`
}

type Config struct {
	DomainStrategy Config_DomainStrategy `json:"domainStrategy,omitempty"`
	Rule           []*RoutingRule        `json:"rule,omitempty"`
	BalancingRule  []*BalancingRule      `json:"balancingRule,omitempty"`
	Script         string                `json:"script,omitempty"`
}

type Rule struct {
	Tag       string
	RuleTag   string
	Balancer  *Balancer
	Condition Condition
	Webhook   *WebhookNotifier
	summary   RuleSummary
}

func (r *Rule) GetTag() (string, error) {
	if r.Balancer != nil {
		return r.Balancer.PickOutbound()
	}
	return r.Tag, nil
}

// Apply checks rule matching of current routing context.
func (r *Rule) Apply(ctx routing.Context) bool {
	return r.Condition.Apply(ctx)
}

func (rr *RoutingRule) BuildCondition() (Condition, error) {
	conds := NewConditionChan()

	if len(rr.LocalOs) > 0 {
		conds.Add(NewLocalOSMatcher(rr.LocalOs))
	}

	if len(rr.InboundTag) > 0 {
		conds.Add(NewInboundTagMatcher(rr.InboundTag))
	}

	if len(rr.Networks) > 0 {
		conds.Add(NewNetworkMatcher(rr.Networks))
	}

	if len(rr.Protocol) > 0 {
		conds.Add(NewProtocolMatcher(rr.Protocol))
	}

	if rr.PortList != nil {
		conds.Add(NewPortMatcher(rr.PortList, MatcherAsType_Target))
	}

	if rr.SourcePortList != nil {
		conds.Add(NewPortMatcher(rr.SourcePortList, MatcherAsType_Source))
	}

	if rr.LocalPortList != nil {
		conds.Add(NewPortMatcher(rr.LocalPortList, MatcherAsType_Local))
	}

	if rr.VlessRouteList != nil {
		conds.Add(NewPortMatcher(rr.VlessRouteList, MatcherAsType_VlessRoute))
	}

	if len(rr.UserEmail) > 0 {
		conds.Add(NewUserMatcher(rr.UserEmail))
	}

	if len(rr.Attributes) > 0 {
		configuredKeys := make(map[string]*regexp.Regexp)
		for key, value := range rr.Attributes {
			pattern, err := regexp.Compile(value)
			if err != nil {
				return nil, err
			}
			configuredKeys[strings.ToLower(key)] = pattern
		}
		conds.Add(&AttributeMatcher{configuredKeys})
	}

	if len(rr.Ip) > 0 {
		cond, err := NewIPMatcher(rr.Ip, MatcherAsType_Target)
		if err != nil {
			return nil, err
		}
		conds.Add(cond)
	}

	if len(rr.SourceIp) > 0 {
		cond, err := NewIPMatcher(rr.SourceIp, MatcherAsType_Source)
		if err != nil {
			return nil, err
		}
		conds.Add(cond)
	}

	if len(rr.LocalIp) > 0 {
		cond, err := NewIPMatcher(rr.LocalIp, MatcherAsType_Local)
		if err != nil {
			return nil, err
		}
		conds.Add(cond)
		errors.LogWarning(context.Background(), "Due to some limitations, in UDP connections, localIP is always equal to listen interface IP, so \"localIP\" rule condition does not work properly on UDP inbound connections that listen on all interfaces")
	}

	if len(rr.Domain) > 0 {
		cond, err := NewDomainMatcher(rr.Domain)
		if err != nil {
			return nil, err
		}
		conds.Add(cond)
	}

	if len(rr.Process) > 0 {
		conds.Add(NewProcessNameMatcher(rr.Process))
	}

	if conds.Len() == 0 {
		return nil, errors.New("this rule has no effective fields")
	}

	return conds, nil
}

// Build builds the balancing rule
func (br *BalancingRule) Build(ctx context.Context, ohm outbound.Manager, observer observatory.Observatory) (*Balancer, error) {
	strategy := strings.ToLower(br.Strategy)
	needsObserver := strategy == "leastping" || strategy == "leastload" ||
		(br.FallbackTag != "" && (strategy == "" || strategy == "random" || strategy == "roundrobin"))
	if needsObserver && observer == nil {
		return nil, errors.New("balancing strategy ", br.Strategy, " requires an observatory")
	}
	var fallbackObserver observatory.Observatory
	if br.FallbackTag != "" {
		fallbackObserver = observer
	}
	switch strategy {
	case "leastping":
		return &Balancer{
			tag:          br.Tag,
			strategyName: strings.ToLower(br.Strategy),
			selectors:    br.OutboundSelector,
			strategy:     &LeastPingStrategy{ctx: ctx, observatory: observer},
			fallbackTag:  br.FallbackTag,
			ohm:          ohm,
		}, nil
	case "roundrobin":
		return &Balancer{
			tag:          br.Tag,
			strategyName: strings.ToLower(br.Strategy),
			selectors:    br.OutboundSelector,
			strategy:     &RoundRobinStrategy{ctx: ctx, observatory: fallbackObserver},
			fallbackTag:  br.FallbackTag,
			ohm:          ohm,
		}, nil
	case "leastload":
		s, ok := br.StrategySettings.(*StrategyLeastLoadConfig)
		if !ok {
			return nil, errors.New("not a StrategyLeastLoadConfig")
		}
		leastLoadStrategy := NewLeastLoadStrategy(s)
		leastLoadStrategy.ctx = ctx
		leastLoadStrategy.observer = observer
		return &Balancer{
			tag:          br.Tag,
			strategyName: strings.ToLower(br.Strategy),
			selectors:    br.OutboundSelector,
			ohm:          ohm,
			fallbackTag:  br.FallbackTag,
			strategy:     leastLoadStrategy,
		}, nil
	case "random":
		fallthrough
	case "":
		return &Balancer{
			tag:          br.Tag,
			strategyName: strings.ToLower(br.Strategy),
			selectors:    br.OutboundSelector,
			ohm:          ohm,
			fallbackTag:  br.FallbackTag,
			strategy:     &RandomStrategy{ctx: ctx, observatory: fallbackObserver},
		}, nil
	default:
		return nil, errors.New("unrecognized balancer type")
	}
}
