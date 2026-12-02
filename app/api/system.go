package api

import (
	"net/http"
	"path"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/core"
)

func (s *Server) version(w http.ResponseWriter, r *http.Request) {
	respond(w, http.StatusOK, fields{
		"version": core.Version(), "build": core.VersionStatement()[0],
		"goVersion": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH,
	})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	features := make([]string, 0)
	for _, component := range s.instance.ListComponents() {
		switch c := component.(type) {
		case *router.Router:
			if !c.Enabled() {
				continue
			}
		case *stats.Instance:
			if !c.Enabled() {
				continue
			}
		}
		name := path.Base(reflect.Indirect(reflect.ValueOf(component)).Type().PkgPath())
		switch component.(type) {
		case *dispatcher.DefaultDispatcher:
			name = "dispatcher"
		case dnstypes.Client:
			name = "dns"
		case observatory.Observatory:
			name = "observatory"
		}
		features = append(features, name)
	}
	sort.Strings(features)
	respond(w, http.StatusOK, fields{
		"version": core.Version(), "startedAt": s.started.UTC(), "uptimeSec": int64(time.Since(s.started).Seconds()),
		"goroutines": runtime.NumGoroutine(), "features": features,
		"memory": fields{"allocBytes": mem.Alloc, "sysBytes": mem.Sys, "numGC": mem.NumGC, "totalAllocBytes": mem.TotalAlloc, "mallocs": mem.Mallocs, "frees": mem.Frees, "liveObjects": mem.Mallocs - mem.Frees, "pauseTotalNs": mem.PauseTotalNs},
	})
}

type observationStatus struct {
	OutboundTag     string                                   `json:"outboundTag"`
	Alive           bool                                     `json:"alive"`
	Delay           int64                                    `json:"delay"`
	LastSeenTime    int64                                    `json:"lastSeenTime"`
	LastTryTime     int64                                    `json:"lastTryTime"`
	LastErrorReason string                                   `json:"lastErrorReason,omitempty"`
	HealthPing      *observatory.HealthPingMeasurementResult `json:"healthPing,omitempty"`
}

func (s *Server) observatoryStatus(w http.ResponseWriter, r *http.Request) {
	observer := s.instance.Observatory()
	if observer == nil {
		missing(w, "observatory is not enabled")
		return
	}
	s.writeObservations(w, r, observer, r.URL.Query().Get("tag"), nil)
}

func (s *Server) writeObservations(w http.ResponseWriter, r *http.Request, observer observatory.Observatory, tag string, tags []string) {
	result, err := observer.GetObservation(r.Context())
	observation, ok := result.(*observatory.ObservationResult)
	if err != nil || !ok {
		internal(w, "could not read observations")
		return
	}
	statuses := make([]observationStatus, 0)
	for _, entry := range observation.GetStatus() {
		if entry == nil || (tag != "" && entry.OutboundTag != tag) || (len(tags) > 0 && !slices.Contains(tags, entry.OutboundTag)) {
			continue
		}
		snapshot := observationStatus{
			OutboundTag: entry.OutboundTag, Alive: entry.Alive, Delay: entry.Delay,
			LastSeenTime: entry.LastSeenTime, LastTryTime: entry.LastTryTime, HealthPing: entry.HealthPing,
		}
		// A probe error can contain a URL or upstream diagnostics with secrets.
		if entry.LastErrorReason != "" {
			snapshot.LastErrorReason = "outbound probe failed"
		}
		if tag != "" {
			respond(w, http.StatusOK, snapshot)
			return
		}
		statuses = append(statuses, snapshot)
	}
	if tag != "" {
		missing(w, "outbound observation not found")
		return
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].OutboundTag < statuses[j].OutboundTag })
	respond(w, http.StatusOK, statuses)
}

func (s *Server) restartLog(w http.ResponseWriter, r *http.Request) {
	logger := s.instance.Logger()
	if logger == nil {
		missing(w, "logging is not enabled")
		return
	}
	if err := logger.Restart(); err != nil {
		internal(w, "could not reopen log files")
		return
	}
	success(w, http.StatusOK)
}
