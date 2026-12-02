package log

import (
	"strings"
	"time"

	"github.com/xtls/xray-core/common/log"
)

func (g *Instance) RuntimeConfig() Config {
	g.RLock()
	defer g.RUnlock()
	return *g.config
}

func (g *Instance) UpdateRuntimeConfig(level *log.Severity, dnsLog *bool, maskAddress *string) error {
	g.Lock()
	defer g.Unlock()

	next := *g.config
	m4, m6 := g.mask4, g.mask6
	if maskAddress != nil {
		var err error
		m4, m6, err = ParseMaskAddress(*maskAddress)
		if err != nil {
			return err
		}
		next.MaskAddress = *maskAddress
	}
	if level != nil {
		next.ErrorLogLevel, next.Disabled = *level, *level == log.Severity_Unknown
	}
	if dnsLog != nil {
		next.EnableDnsLog = *dnsLog
	}
	previous := g.config
	g.config = &next
	if g.active && previous.Disabled != next.Disabled {
		if err := g.open(); err != nil {
			g.config = previous
			return err
		}
	}
	g.mask4, g.mask6, g.dns = m4, m6, next.EnableDnsLog
	g.updateSeverity()
	return nil
}

type StreamEvent struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Type    string    `json:"type"`
	Message string    `json:"message"`
}

type Subscription struct {
	events chan StreamEvent
	level  log.Severity
}

func (s *Subscription) Events() <-chan StreamEvent { return s.events }

func (g *Instance) Subscribe(level log.Severity) *Subscription {
	sub := &Subscription{events: make(chan StreamEvent, 128), level: level}
	g.Lock()
	defer g.Unlock()
	if g.subscriptions == nil {
		g.subscriptions = make(map[*Subscription]struct{})
	}
	g.subscriptions[sub] = struct{}{}
	g.updateSeverity()
	return sub
}

func (g *Instance) Unsubscribe(sub *Subscription) {
	g.Lock()
	defer g.Unlock()
	delete(g.subscriptions, sub)
	g.updateSeverity()
}

func (g *Instance) SetSubscriptionLevel(sub *Subscription, level log.Severity) {
	g.Lock()
	defer g.Unlock()
	if _, active := g.subscriptions[sub]; active {
		sub.level = level
		g.updateSeverity()
	}
}

func (g *Instance) updateSeverity() {
	level := g.config.ErrorLogLevel
	if g.config.Disabled {
		level = log.Severity_Unknown
	}
	for sub := range g.subscriptions {
		level = max(level, sub.level)
	}
	g.severity.Store(int32(level))
}

func (g *Instance) publish(original, masked log.Message) {
	level, kind := log.Severity_Info, "access"
	switch m := original.(type) {
	case *log.GeneralMessage:
		level, kind = m.Severity, "general"
	case *log.AccessMessage:
	case *log.DNSLog:
		if !g.dns {
			return
		}
		kind = "dns"
	default:
		return
	}
	var event *StreamEvent
	for sub := range g.subscriptions {
		if level > sub.level {
			continue
		}
		if event == nil {
			event = &StreamEvent{time.Now().UTC(), strings.ToLower(level.String()), kind, masked.String()}
		}
		// A slow subscriber drops queued data without delaying the logger.
		select {
		case sub.events <- *event:
		default:
			select {
			case <-sub.events:
			default:
			}
			select {
			case sub.events <- *event:
			default:
			}
		}
	}
}
