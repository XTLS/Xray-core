package router

import (
	"context"
	sync "sync"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/errors"
)

type BalancingStrategy interface {
	PickOutbound([]string) string
}

type BalancingPrincipleTarget interface {
	GetPrincipleTarget([]string) []string
}

// Round-robin and random only exclude outbounds known to be down.
func filterAvailableOutbounds(ctx context.Context, observer observatory.Observatory, tags []string) []string {
	if observer == nil {
		return tags
	}
	report, err := observer.GetObservation(ctx)
	if err != nil {
		return tags
	}
	result, ok := report.(*observatory.ObservationResult)
	if !ok {
		return tags
	}

	statuses := result.GetStatus()
	byTag := make(map[string]*observatory.OutboundStatus, len(statuses))
	for _, status := range statuses {
		byTag[status.OutboundTag] = status
	}

	available := make([]string, 0, len(tags))
	for _, tag := range tags {
		status := byTag[tag]
		// Treat an expired burst window like a tag that hasn't been probed yet.
		if status == nil || status.Alive || (status.HealthPing != nil && status.HealthPing.All == 0) {
			available = append(available, tag)
		}
	}
	return available
}

type RoundRobinStrategy struct {
	ctx         context.Context
	observatory observatory.Observatory
	mu          sync.Mutex
	index       int
}

func (s *RoundRobinStrategy) GetPrincipleTarget(strings []string) []string {
	return strings
}

func (s *RoundRobinStrategy) PickOutbound(tags []string) string {
	tags = filterAvailableOutbounds(s.ctx, s.observatory, tags)
	n := len(tags)
	if n == 0 {
		// goes to fallbackTag
		return ""
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	tag := tags[s.index%n]
	s.index = (s.index + 1) % n
	return tag
}

type Balancer struct {
	selectors   []string
	strategy    BalancingStrategy
	ohm         outbound.Manager
	fallbackTag string

	override override
}

// PickOutbound picks the tag of a outbound
func (b *Balancer) PickOutbound() (string, error) {
	candidates, err := b.SelectOutbounds()
	if err != nil {
		if b.fallbackTag != "" {
			errors.LogInfo(context.Background(), "fallback to [", b.fallbackTag, "], due to error: ", err)
			return b.fallbackTag, nil
		}
		return "", err
	}
	var tag string
	if o := b.override.Get(); o != "" {
		tag = o
	} else {
		tag = b.strategy.PickOutbound(candidates)
	}
	if tag == "" {
		if b.fallbackTag != "" {
			errors.LogInfo(context.Background(), "fallback to [", b.fallbackTag, "], due to empty tag returned")
			return b.fallbackTag, nil
		}
		// will use default handler
		return "", errors.New("balancing strategy returns empty tag")
	}
	return tag, nil
}

// SelectOutbounds select outbounds with selectors of the Balancer
func (b *Balancer) SelectOutbounds() ([]string, error) {
	if b.ohm == nil {
		return nil, errors.New("outbound selector is unavailable")
	}
	return b.ohm.Select(b.selectors), nil
}

func (r *Router) GetPrincipleTarget(tag string) ([]string, error) {
	if b, ok := r.balancer(tag); ok {
		if s, ok := b.strategy.(BalancingPrincipleTarget); ok {
			candidates, err := b.SelectOutbounds()
			if err != nil {
				return nil, errors.New("unable to select outbounds").Base(err)
			}
			return s.GetPrincipleTarget(candidates), nil
		}
		return nil, errors.New("unsupported GetPrincipleTarget")
	}
	return nil, errors.New("cannot find tag")
}

func (r *Router) SetOverrideTarget(tag, target string) error {
	if b, ok := r.balancer(tag); ok {
		b.override.Put(target)
		return nil
	}
	return errors.New("cannot find tag")
}

func (r *Router) GetOverrideTarget(tag string) (string, error) {
	if b, ok := r.balancer(tag); ok {
		return b.override.Get(), nil
	}
	return "", errors.New("cannot find tag")
}

func (r *Router) balancer(tag string) (*Balancer, bool) {
	balancers := r.balancers.Load()
	if balancers == nil {
		return nil, false
	}
	balancer, ok := (*balancers)[tag]
	return balancer, ok
}
