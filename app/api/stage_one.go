package api

import (
	"errors"
	"io"
	"net/http"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	appdns "github.com/xtls/xray-core/app/dns"
	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/observatory"
	apppolicy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/geodata"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/infra/conf"
)

func (s *Server) registerStageOne(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/system/gc", func(w http.ResponseWriter, r *http.Request) {
		runtime.GC()
		debug.FreeOSMemory()
		success(w, http.StatusOK)
	})
	mux.HandleFunc("POST /v1/geodata/reload", func(w http.ResponseWriter, r *http.Request) {
		if err := geodata.ReloadAll(); err != nil {
			internal(w, "could not reload geodata")
			return
		}
		success(w, http.StatusOK)
	})
	mux.HandleFunc("POST /v1/observatory/probe", s.probeObservatory)
	mux.HandleFunc("POST /v1/dns/query", s.queryDNS)
	mux.HandleFunc("POST /v1/dns/cache/clear", s.clearDNSCache)
	mux.HandleFunc("GET /v1/dns/hosts", s.dnsHosts)
	mux.HandleFunc("PUT /v1/dns/hosts", s.dnsHosts)
	mux.HandleFunc("GET /v1/log/config", s.logConfig)
	mux.HandleFunc("PUT /v1/log/config", s.logConfig)
	mux.HandleFunc("GET /v1/policy", s.getPolicy)
	mux.HandleFunc("PUT /v1/policy/levels/{level}", s.changePolicyLevel)
	mux.HandleFunc("DELETE /v1/policy/levels/{level}", s.changePolicyLevel)
	mux.HandleFunc("PUT /v1/policy/system", s.setSystemPolicy)
	mux.HandleFunc("GET /v1/ws/traffic", s.trafficStream)
	mux.HandleFunc("GET /v1/ws/logs", s.logStream)
}

func (s *Server) probeObservatory(w http.ResponseWriter, r *http.Request) {
	observer, ok := s.instance.GetFeature(extension.ObservatoryType()).(extension.Observatory)
	if !ok {
		missing(w, "observatory is not enabled")
		return
	}
	var input struct {
		Tags []string `json:"tags"`
	}
	// A body is optional, including for callers that send an empty chunked body.
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			invalid(w, "could not read probe request")
			return
		}
		if len(raw) > 0 {
			r.Body = io.NopCloser(strings.NewReader(string(raw)))
			if !decode(w, r, &input) {
				return
			}
		}
	}
	var err error
	switch o := observer.(type) {
	case *observatory.Observer:
		err = o.Probe(r.Context(), input.Tags)
	case interface{ ProbeTags([]string) error }:
		err = o.ProbeTags(input.Tags)
	case extension.BurstObservatory:
		o.Check(input.Tags)
	default:
		unsupported(w, "observatory does not support immediate probes")
		return
	}
	if err != nil {
		if errors.Is(err, observatory.ErrUnknownProbeTarget) {
			missing(w, "outbound to probe was not found")
		} else {
			internal(w, "outbound probe did not complete")
		}
		return
	}
	s.writeObservations(w, r, observer, "", input.Tags)
}

func (s *Server) dns(w http.ResponseWriter) *appdns.DNS {
	instance, _ := s.instance.GetFeature(dns.ClientType()).(*appdns.DNS)
	if instance == nil {
		missing(w, "DNS is not enabled")
	}
	return instance
}

func (s *Server) queryDNS(w http.ResponseWriter, r *http.Request) {
	instance := s.dns(w)
	if instance == nil {
		return
	}
	var input struct {
		Domain  string `json:"domain"`
		IPv4    *bool  `json:"ipv4"`
		IPv6    *bool  `json:"ipv6"`
		FakeDNS bool   `json:"fakeDns"`
	}
	if !decode(w, r, &input) {
		return
	}
	ipv4, ipv6 := input.IPv4 == nil || *input.IPv4, input.IPv6 == nil || *input.IPv6
	if strings.TrimSpace(input.Domain) == "" || strings.ContainsAny(input.Domain, " /\t\r\n") || (!ipv4 && !ipv6) {
		invalid(w, "domain and at least one address family are required")
		return
	}
	ips, ttl, err := instance.LookupIP(input.Domain, dns.IPOption{IPv4Enable: ipv4, IPv6Enable: ipv6, FakeEnable: input.FakeDNS})
	if err != nil && !errors.Is(err, dns.ErrEmptyResponse) {
		if dns.RCodeFromError(err) == 3 {
			missing(w, "domain not found")
		} else {
			internal(w, "DNS lookup failed")
		}
		return
	}
	respond(w, http.StatusOK, fields{"ips": append([]net.IP{}, ips...), "ttl": ttl})
}

func (s *Server) clearDNSCache(w http.ResponseWriter, r *http.Request) {
	if instance := s.dns(w); instance != nil {
		instance.ClearCache()
		success(w, http.StatusOK)
	}
}

func (s *Server) dnsHosts(w http.ResponseWriter, r *http.Request) {
	instance := s.dns(w)
	if instance == nil {
		return
	}
	if r.Method == http.MethodPut {
		var input conf.HostsWrapper
		if !decode(w, r, &input) {
			return
		}
		for _, address := range input.Hosts {
			if address == nil {
				invalid(w, "host addresses must not be null")
				return
			}
		}
		mappings, err := input.Build()
		if err == nil {
			err = instance.ReplaceHosts(mappings)
		}
		if err != nil {
			invalid(w, "invalid DNS hosts configuration")
			return
		}
		success(w, http.StatusOK)
		return
	}
	hosts := make(fields)
	for _, mapping := range instance.HostMappings() {
		var key string
		if geo := mapping.Domain.GetGeosite(); geo != nil {
			key = "ext:" + geo.File + ":" + geo.Code
			if geo.Attrs != "" {
				key += "@" + geo.Attrs
			}
		} else if custom := mapping.Domain.GetCustom(); custom != nil {
			switch custom.Type {
			case geodata.Domain_Substr:
				key = "keyword:" + custom.Value
			case geodata.Domain_Regex:
				key = "regexp:" + custom.Value
			case geodata.Domain_Domain:
				key = "domain:" + custom.Value
			case geodata.Domain_Full:
				key = custom.Value
				if strings.Contains(key, ":") {
					key = "full:" + key
				}
			}
		}
		if key == "" {
			continue
		}
		if mapping.ProxiedDomain != "" {
			hosts[key] = mapping.ProxiedDomain
			continue
		}
		addresses := make([]string, 0, len(mapping.Ip))
		for _, ip := range mapping.Ip {
			addresses = append(addresses, net.IP(ip).String())
		}
		if len(addresses) == 1 {
			hosts[key] = addresses[0]
		} else {
			hosts[key] = addresses
		}
	}
	respond(w, http.StatusOK, hosts)
}

func (s *Server) logger(w http.ResponseWriter) *applog.Instance {
	logger, _ := s.instance.GetFeature((*applog.Instance)(nil)).(*applog.Instance)
	if logger == nil {
		missing(w, "logging is not enabled")
	}
	return logger
}

func (s *Server) logConfig(w http.ResponseWriter, r *http.Request) {
	logger := s.logger(w)
	if logger == nil {
		return
	}
	if r.Method != http.MethodPut {
		cfg := logger.RuntimeConfig()
		level := strings.ToLower(cfg.ErrorLogLevel.String())
		if cfg.Disabled || cfg.ErrorLogLevel == 0 {
			level = "none"
		}
		respond(w, http.StatusOK, fields{"loglevel": level, "dnsLog": cfg.EnableDnsLog, "maskAddress": cfg.MaskAddress})
		return
	}
	var input struct {
		Level       *string `json:"loglevel"`
		DNSLog      *bool   `json:"dnsLog"`
		MaskAddress *string `json:"maskAddress"`
	}
	if !decode(w, r, &input) {
		return
	}
	var severity *clog.Severity
	if input.Level != nil {
		level := strings.ToLower(*input.Level)
		if !validLogLevel(level) && level != "none" {
			invalid(w, "invalid loglevel")
			return
		}
		severity = (&conf.LogConfig{LogLevel: level}).Build().ErrorLogLevel.Enum()
	}
	if input.MaskAddress != nil {
		if _, _, err := applog.ParseMaskAddress(*input.MaskAddress); err != nil {
			invalid(w, "invalid maskAddress")
			return
		}
	}
	if err := logger.UpdateRuntimeConfig(severity, input.DNSLog, input.MaskAddress); err != nil {
		internal(w, "could not update log configuration")
		return
	}
	success(w, http.StatusOK)
}

func (s *Server) policy(w http.ResponseWriter) *apppolicy.Instance {
	instance, _ := s.instance.GetFeature(policy.ManagerType()).(*apppolicy.Instance)
	if instance == nil {
		missing(w, "policy is not enabled")
	}
	return instance
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	instance := s.policy(w)
	if instance == nil {
		return
	}
	levels, system := instance.Snapshot()
	output := make(map[uint32]fields, len(levels))
	for level, p := range levels {
		buffer := p.Buffer.PerConnection
		if buffer >= 0 {
			buffer /= 1024
		}
		output[level] = fields{
			"handshake": p.Timeouts.Handshake / time.Second, "connIdle": p.Timeouts.ConnectionIdle / time.Second,
			"uplinkOnly": p.Timeouts.UplinkOnly / time.Second, "downlinkOnly": p.Timeouts.DownlinkOnly / time.Second,
			"statsUserUplink": p.Stats.UserUplink, "statsUserDownlink": p.Stats.UserDownlink,
			"statsUserOnline": p.Stats.UserOnline, "bufferSize": buffer,
		}
	}
	respond(w, http.StatusOK, fields{"levels": output, "system": conf.SystemPolicy{
		StatsInboundUplink: system.Stats.InboundUplink, StatsInboundDownlink: system.Stats.InboundDownlink,
		StatsOutboundUplink: system.Stats.OutboundUplink, StatsOutboundDownlink: system.Stats.OutboundDownlink,
	}})
}

func (s *Server) changePolicyLevel(w http.ResponseWriter, r *http.Request) {
	instance := s.policy(w)
	if instance == nil {
		return
	}
	level, err := strconv.ParseUint(r.PathValue("level"), 10, 32)
	if err != nil {
		invalid(w, "level must be an unsigned 32-bit integer")
		return
	}
	if r.Method == http.MethodDelete {
		if !instance.DeleteLevel(uint32(level)) {
			missing(w, "policy level not found")
			return
		}
	} else {
		var input conf.Policy
		if !decode(w, r, &input) {
			return
		}
		config, err := input.Build()
		if err != nil {
			invalid(w, "invalid policy level")
			return
		}
		instance.SetLevel(uint32(level), config)
	}
	success(w, http.StatusOK)
}

func (s *Server) setSystemPolicy(w http.ResponseWriter, r *http.Request) {
	instance := s.policy(w)
	if instance == nil {
		return
	}
	var input conf.SystemPolicy
	if !decode(w, r, &input) {
		return
	}
	config, err := input.Build()
	if err != nil {
		invalid(w, "invalid system policy")
		return
	}
	instance.SetSystem(config)
	success(w, http.StatusOK)
}
