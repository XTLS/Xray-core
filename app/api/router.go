package api

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/app/router"
	statsapp "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf"
)

func (s *Server) registerRouter(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/router/rules", s.listRules)
	mux.HandleFunc("POST /v1/router/rules", s.addRule)
	mux.HandleFunc("PUT /v1/router/rules", s.replaceRules)
	mux.HandleFunc("DELETE /v1/router/rules/{ruleTag}", s.deleteRule)
	mux.HandleFunc("POST /v1/router/test", s.testRoute)
	mux.HandleFunc("GET /v1/router/balancers", s.listBalancers)
	mux.HandleFunc("GET /v1/router/balancers/{tag}", s.getBalancer)
	mux.HandleFunc("PUT /v1/router/balancers/{tag}", s.putBalancer)
	mux.HandleFunc("DELETE /v1/router/balancers/{tag}", s.deleteBalancer)
	mux.HandleFunc("PUT /v1/router/balancers/{tag}/override", s.overrideBalancer)
	mux.HandleFunc("GET /v1/ws/routing", s.routingStream)
}

func (s *Server) router(w http.ResponseWriter) *router.Router {
	instance, _ := s.instance.GetFeature(routing.RouterType()).(*router.Router)
	if instance == nil {
		missing(w, "routing is not enabled")
	}
	return instance
}

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	if instance := s.router(w); instance != nil {
		respond(w, http.StatusOK, instance.RuleSummaries())
	}
}

func (s *Server) addRule(w http.ResponseWriter, r *http.Request) {
	instance := s.router(w)
	if instance == nil {
		return
	}
	var raw json.RawMessage
	if !decode(w, r, &raw) {
		return
	}
	var options struct {
		Append *bool `json:"append"`
	}
	if err := json.Unmarshal(raw, &options); err != nil {
		invalid(w, "append must be a boolean")
		return
	}
	config, err := (&conf.RouterConfig{RuleList: []json.RawMessage{raw}}).Build()
	if err == nil {
		err = instance.InsertRules(config.Rule, options.Append == nil || *options.Append)
	}
	if err != nil {
		ruleError(w, err)
		return
	}
	success(w, http.StatusCreated)
}

func (s *Server) replaceRules(w http.ResponseWriter, r *http.Request) {
	instance := s.router(w)
	if instance == nil {
		return
	}
	var config struct {
		Rules     *[]json.RawMessage `json:"rules"`
		Balancers json.RawMessage    `json:"balancers"`
	}
	if !decode(w, r, &config) {
		return
	}
	if config.Rules == nil {
		invalid(w, "rules must be an array")
		return
	}
	native := &conf.RouterConfig{RuleList: *config.Rules}
	if config.Balancers != nil {
		if string(config.Balancers) == "null" || json.Unmarshal(config.Balancers, &native.Balancers) != nil {
			invalid(w, "balancers must be an array")
			return
		}
		for _, balancer := range native.Balancers {
			if balancer == nil {
				invalid(w, "balancers must contain valid objects")
				return
			}
		}
	}
	built, err := native.Build()
	if err == nil {
		if config.Balancers == nil {
			err = instance.ReplaceRules(built.Rule)
		} else {
			err = instance.ReplaceRulesAndBalancers(built)
		}
	}
	if err != nil {
		ruleError(w, err)
		return
	}
	success(w, http.StatusOK)
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) {
	if instance := s.router(w); instance != nil {
		if err := instance.RemoveRule(r.PathValue("ruleTag")); err != nil {
			ruleError(w, err)
			return
		}
		success(w, http.StatusOK)
	}
}

func ruleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, router.ErrRuleExists):
		conflict(w, "routing rule tag already exists")
	case errors.Is(err, router.ErrRuleNotFound):
		missing(w, "routing rule not found")
	case errors.Is(err, router.ErrScriptRouting):
		unsupported(w, "operation requires declarative routing rules")
	default:
		invalid(w, "invalid routing rule configuration")
	}
}

func (s *Server) testRoute(w http.ResponseWriter, r *http.Request) {
	instance := s.router(w)
	if instance == nil {
		return
	}
	var input struct {
		InboundTag string            `json:"inboundTag"`
		ResolveDNS *bool             `json:"resolveDns"`
		User       string            `json:"user"`
		Source     string            `json:"source"`
		Target     string            `json:"target"`
		Local      string            `json:"local"`
		Network    string            `json:"network"`
		Protocol   string            `json:"protocol"`
		Attributes map[string]string `json:"attributes"`
		VlessRoute xnet.Port         `json:"vlessRoute"`
	}
	if !decode(w, r, &input) {
		return
	}

	var network xnet.Network
	switch strings.ToLower(input.Network) {
	case "", "tcp":
		network = xnet.Network_TCP
	case "udp":
		network = xnet.Network_UDP
	default:
		invalid(w, "network must be tcp or udp")
		return
	}
	source, validSource := routeAddress(input.Source, network, true)
	target, validTarget := routeAddress(input.Target, network, false)
	local, validLocal := routeAddress(input.Local, network, true)
	if !validSource || !validTarget || !validLocal {
		invalid(w, "invalid route address, expected a host or host:port")
		return
	}
	result, err := instance.TestRoute(&routingsession.Context{
		Inbound: &session.Inbound{
			Tag: input.InboundTag, Source: source, Local: local,
			User: &protocol.MemoryUser{Email: input.User}, VlessRoute: input.VlessRoute,
		},
		Outbound: &session.Outbound{Target: target},
		Content: &session.Content{
			Protocol: input.Protocol, Attributes: input.Attributes,
		},
	}, input.ResolveDNS == nil || *input.ResolveDNS)
	switch {
	case errors.Is(err, router.ErrScriptRouting):
		ruleError(w, err)
	case errors.Is(err, common.ErrNoClue):
		missing(w, "no routing rule matched")
	case err != nil:
		missing(w, "matched rule has no usable outbound")
	default:
		output := fields{
			"ruleTag": result.GetRuleTag(), "outboundTag": result.GetOutboundTag(),
			"outboundGroupTags": append([]string{}, result.GetOutboundGroupTags()...),
		}
		if route, ok := result.(*router.Route); ok {
			if ips := route.ResolvedIPs(); len(ips) > 0 {
				output["resolvedIps"] = ips
			}
		}
		respond(w, http.StatusOK, output)
	}
}

func routeAddress(value string, network xnet.Network, ipOnly bool) (xnet.Destination, bool) {
	if value == "" {
		if !ipOnly {
			return xnet.Destination{Network: network, Address: xnet.AnyIP}, true
		}
		return xnet.Destination{}, true
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		host = strings.TrimPrefix(strings.TrimSuffix(value, "]"), "[")
		if net.ParseIP(host) == nil && strings.ContainsAny(host, ":[]") {
			return xnet.Destination{}, false
		}
	}
	if host == "" || strings.ContainsAny(host, " /\t\r\n") {
		return xnet.Destination{}, false
	}
	address := xnet.ParseAddress(host)
	if ipOnly && !address.Family().IsIP() {
		return xnet.Destination{}, false
	}
	result := xnet.Destination{Network: network, Address: address}
	if port != "" {
		result.Port, err = xnet.PortFromString(port)
		if err != nil {
			return xnet.Destination{}, false
		}
	}
	return result, true
}

func (s *Server) listBalancers(w http.ResponseWriter, r *http.Request) {
	if instance := s.router(w); instance != nil {
		respond(w, http.StatusOK, instance.BalancerSummaries())
	}
}

func (s *Server) getBalancer(w http.ResponseWriter, r *http.Request) {
	if instance := s.router(w); instance != nil {
		item, ok := instance.BalancerSummary(r.PathValue("tag"))
		if !ok {
			missing(w, "balancer not found")
			return
		}
		respond(w, http.StatusOK, item)
	}
}

func (s *Server) overrideBalancer(w http.ResponseWriter, r *http.Request) {
	instance := s.router(w)
	if instance == nil {
		return
	}
	var body struct {
		Target *string `json:"target"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Target == nil {
		invalid(w, "target is required, use an empty string to clear the override")
		return
	}
	if *body.Target != "" {
		manager := s.outbounds(w)
		if manager == nil {
			return
		}
		if !isManagedOutbound(manager.GetHandler(*body.Target)) {
			missing(w, "target outbound not found")
			return
		}
	}
	if err := instance.SetOverrideTarget(r.PathValue("tag"), *body.Target); err != nil {
		missing(w, "balancer not found")
		return
	}
	success(w, http.StatusOK)
}

func (s *Server) routingStream(w http.ResponseWriter, r *http.Request) {
	instance := s.router(w)
	if instance == nil {
		return
	}
	manager := s.stats(w)
	if manager == nil {
		return
	}
	if !websocket.IsWebSocketUpgrade(r) {
		invalid(w, "expected a WebSocket upgrade")
		return
	}
	channel, err := manager.GetOrRegisterChannel(statsapp.RoutingChannelName)
	if err != nil {
		internal(w, "could not initialize routing stream")
		return
	}
	subscription, err := channel.Subscribe()
	if err != nil {
		internal(w, "could not subscribe to routing stream")
		return
	}

	// Attach before upgrading so a connected client can immediately observe
	// matching traffic. Remove the publisher when the last stream exits.
	s.streamMu.Lock()
	if s.streams == 0 {
		instance.SetRoutingChannel(channel)
	}
	s.streams++
	s.streamMu.Unlock()
	defer func() {
		s.streamMu.Lock()
		s.streams--
		if s.streams == 0 {
			instance.SetRoutingChannel(nil)
		}
		s.streamMu.Unlock()
		_ = channel.Unsubscribe(subscription)
	}()

	conn, err := s.upgrade(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	disconnected := readStream(conn, nil)
	pings := time.NewTicker(25 * time.Second)
	defer pings.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-disconnected:
			return
		case <-pings.C:
			if err := pingStream(conn); err != nil {
				return
			}
		case value, ok := <-subscription:
			if !ok {
				return
			}
			event, ok := value.(router.RoutingEvent)
			if !ok {
				continue
			}
			if err := writeStream(conn, event); err != nil {
				return
			}
		}
	}
}

func (s *Server) putBalancer(w http.ResponseWriter, r *http.Request) {
	instance := s.router(w)
	if instance == nil {
		return
	}
	var input conf.BalancingRule
	if !decode(w, r, &input) || !changeTag(w, r, &input.Tag) {
		return
	}
	built, err := input.Build()
	if err == nil {
		err = instance.UpsertBalancer(built)
	}
	if err != nil {
		ruleError(w, err)
		return
	}
	success(w, http.StatusOK)
}

func (s *Server) deleteBalancer(w http.ResponseWriter, r *http.Request) {
	if instance := s.router(w); instance != nil {
		err := instance.DeleteBalancer(r.PathValue("tag"))
		var ref router.BalancerReference
		switch {
		case err == nil:
			success(w, http.StatusOK)
		case errors.Is(err, router.ErrBalancerNotFound):
			missing(w, err.Error())
		case errors.As(err, &ref):
			conflict(w, ref.Error())
		default:
			ruleError(w, err)
		}
	}
}
