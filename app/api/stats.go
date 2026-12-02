package api

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/xtls/xray-core/features/stats"
)

func (s *Server) registerStats(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/stats/traffic", s.traffic)
	mux.HandleFunc("POST /v1/stats/traffic/reset", s.traffic)
	mux.HandleFunc("GET /v1/stats/counters", s.counters)
	mux.HandleFunc("POST /v1/stats/counters/reset", s.counters)
	mux.HandleFunc("GET /v1/stats/online", s.online)
	mux.HandleFunc("GET /v1/stats/online/{email}", s.online)
	mux.HandleFunc("POST /v1/stats/online/reset", s.online)
}

func (s *Server) stats(w http.ResponseWriter) stats.Manager {
	manager, _ := s.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	switch manager.(type) {
	case nil, stats.NoopManager, *stats.NoopManager:
		missing(w, "statistics are not enabled")
		return nil
	default:
		return manager
	}
}

type trafficItem struct {
	Scope    string `json:"scope"`
	Name     string `json:"name"`
	Uplink   int64  `json:"uplink"`
	Downlink int64  `json:"downlink"`
}

type trafficKey struct {
	scope string
	name  string
}

func validScope(scope string) bool {
	switch scope {
	case "all", "inbound", "outbound", "user":
		return true
	default:
		return false
	}
}

func (s *Server) traffic(w http.ResponseWriter, r *http.Request) {
	manager := s.stats(w)
	if manager == nil {
		return
	}
	reset := r.Method == http.MethodPost
	var filter struct {
		Scope string   `json:"scope"`
		Names []string `json:"names"`
	}
	if reset {
		if !decode(w, r, &filter) {
			return
		}
	} else {
		filter.Scope = r.URL.Query().Get("scope")
		if name := r.URL.Query().Get("name"); name != "" {
			filter.Names = []string{name}
		}
	}
	if filter.Scope == "" {
		filter.Scope = "all"
	}
	if !validScope(filter.Scope) {
		invalid(w, "scope must be all, inbound, outbound or user")
		return
	}
	names := make(map[string]struct{}, len(filter.Names))
	for _, name := range filter.Names {
		names[name] = struct{}{}
	}
	sampledAt := time.Now().UTC()
	respond(w, http.StatusOK, fields{"sampledAt": sampledAt, "items": sampleTraffic(manager, filter.Scope, names, reset)})
}

func sampleTraffic(manager stats.Manager, scopeFilter string, names map[string]struct{}, reset bool) []trafficItem {
	items := make(map[trafficKey]trafficItem)
	manager.VisitCounters(func(name string, counter stats.Counter) bool {
		scope, path, ok := strings.Cut(name, ">>>")
		if !ok || scope == "all" || !validScope(scope) || (scopeFilter != "all" && scopeFilter != scope) {
			return true
		}
		var direction string
		switch {
		case strings.HasSuffix(path, ">>>traffic>>>uplink"):
			direction = "uplink"
		case strings.HasSuffix(path, ">>>traffic>>>downlink"):
			direction = "downlink"
		default:
			return true
		}
		key := trafficKey{scope, strings.TrimSuffix(path, ">>>traffic>>>"+direction)}
		if _, match := names[key.name]; len(names) > 0 && !match {
			return true
		}
		item := items[key]
		item.Scope, item.Name = key.scope, key.name
		value := sampleCounter(counter, reset)
		if direction == "uplink" {
			item.Uplink = value
		} else {
			item.Downlink = value
		}
		items[key] = item
		return true
	})
	result := make([]trafficItem, 0, len(items))
	for _, item := range items {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Scope == result[j].Scope {
			return result[i].Name < result[j].Name
		}
		return result[i].Scope < result[j].Scope
	})
	return result
}

func sampleCounter(counter stats.Counter, reset bool) int64 {
	if reset {
		return counter.Set(0)
	}
	return counter.Value()
}

type counterItem struct {
	Name  string `json:"name"`
	Value int64  `json:"value"`
}

func (s *Server) counters(w http.ResponseWriter, r *http.Request) {
	manager := s.stats(w)
	if manager == nil {
		return
	}
	reset := r.Method == http.MethodPost
	pattern := r.URL.Query().Get("pattern")
	if reset {
		var body struct {
			Pattern string `json:"pattern"`
		}
		if !decode(w, r, &body) {
			return
		}
		pattern = body.Pattern
	}
	// Substring matching is the legacy default. A regex: prefix explicitly
	// selects regular expressions, including for reset requests.
	regex, isRegex := strings.CutPrefix(pattern, "regex:")
	var re *regexp.Regexp
	if isRegex {
		var err error
		re, err = regexp.Compile(regex)
		if err != nil {
			invalid(w, "invalid counter regular expression")
			return
		}
	}
	sampledAt := time.Now().UTC()
	items := make([]counterItem, 0)
	manager.VisitCounters(func(name string, counter stats.Counter) bool {
		if (re != nil && re.MatchString(name)) || (re == nil && strings.Contains(name, pattern)) {
			items = append(items, counterItem{name, sampleCounter(counter, reset)})
		}
		return true
	})
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	respond(w, http.StatusOK, fields{"sampledAt": sampledAt, "items": items})
}

type onlineIP struct {
	IP       string `json:"ip"`
	LastSeen int64  `json:"lastSeen"`
}

type onlineUser struct {
	Email    string      `json:"email"`
	IPCount  int         `json:"ipCount"`
	IPs      *[]onlineIP `json:"ips,omitempty"`
	Uplink   *int64      `json:"uplink,omitempty"`
	Downlink *int64      `json:"downlink,omitempty"`
}

func (s *Server) online(w http.ResponseWriter, r *http.Request) {
	manager := s.stats(w)
	if manager == nil {
		return
	}
	email := r.PathValue("email")
	reset := r.Method == http.MethodPost
	includeTraffic := reset || r.URL.Query().Get("includeTraffic") == "true"
	detail := reset || email != "" || r.URL.Query().Get("detail") == "true"
	result := make([]onlineUser, 0)
	manager.VisitOnlineMaps(func(name string, online stats.OnlineMap) bool {
		if !strings.HasPrefix(name, "user>>>") || !strings.HasSuffix(name, ">>>online") {
			return true
		}
		user := strings.TrimSuffix(strings.TrimPrefix(name, "user>>>"), ">>>online")
		if email != "" && user != email {
			return true
		}
		item := onlineUser{Email: user}
		if detail {
			ips := make([]onlineIP, 0)
			online.ForEach(func(ip string, lastSeen int64) bool {
				ips = append(ips, onlineIP{ip, lastSeen})
				return true
			})
			item.IPCount, item.IPs = len(ips), &ips
		} else {
			item.IPCount = online.Count()
		}
		if item.IPCount != 0 || email != "" {
			result = append(result, item)
		}
		return email == ""
	})
	for i := range result {
		item := &result[i]
		if includeTraffic {
			prefix := "user>>>" + item.Email + ">>>traffic>>>"
			var up, down int64
			if c := manager.GetCounter(prefix + "uplink"); c != nil {
				up = sampleCounter(c, reset)
			}
			if c := manager.GetCounter(prefix + "downlink"); c != nil {
				down = sampleCounter(c, reset)
			}
			item.Uplink, item.Downlink = &up, &down
		}
		if item.IPs != nil {
			ips := *item.IPs
			sort.Slice(ips, func(i, j int) bool { return ips[i].IP < ips[j].IP })
		}
	}
	if email != "" {
		if len(result) == 0 {
			missing(w, "no online statistics for this user")
			return
		}
		respond(w, http.StatusOK, result[0])
		return
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Email < result[j].Email })
	respond(w, http.StatusOK, result)
}
