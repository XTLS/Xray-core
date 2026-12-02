package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/xtls/xray-core/common/errors"
)

type fields = map[string]interface{}

func respond(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func success(w http.ResponseWriter, status int) {
	respond(w, status, fields{"ok": true})
}

func fail(w http.ResponseWriter, status int, code, message string) {
	respond(w, status, fields{"error": fields{"code": code, "message": message}})
}

func invalid(w http.ResponseWriter, message string) {
	fail(w, http.StatusBadRequest, "invalid_request", message)
}

func missing(w http.ResponseWriter, message string) {
	fail(w, http.StatusNotFound, "not_found", message)
}

func conflict(w http.ResponseWriter, message string) {
	fail(w, http.StatusConflict, "conflict", message)
}

func unsupported(w http.ResponseWriter, message string) {
	fail(w, http.StatusNotImplemented, "not_supported", message)
}

func internal(w http.ResponseWriter, message string) {
	fail(w, http.StatusInternalServerError, "internal_error", message)
}

func decode(w http.ResponseWriter, r *http.Request, value interface{}) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	decoder := json.NewDecoder(r.Body)
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil || decoder.Decode(new(json.RawMessage)) != io.EOF ||
		!bytes.HasPrefix(raw, []byte("{")) || json.Unmarshal(raw, value) != nil {
		invalid(w, "expected a single valid JSON object")
		return false
	}
	return true
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/system/version", s.version)
	mux.HandleFunc("GET /v1/system/status", s.status)
	mux.HandleFunc("GET /v1/observatory/status", s.observatoryStatus)
	mux.HandleFunc("POST /v1/log/restart", s.restartLog)
	s.registerHandlers(mux)
	s.registerUsers(mux)
	s.registerRouter(mux)
	s.registerStats(mux)
	s.registerStageOne(mux)
	routes := s.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Native configuration builders may panic on malformed nested input.
		// Keep arbitrary configuration values out of both responses and logs.
		defer func() {
			if recover() != nil {
				errors.LogWarning(r.Context(), "API request failed unexpectedly")
				internal(w, "request failed unexpectedly")
			}
		}()
		if _, pattern := mux.Handler(r); pattern != "" {
			if !strings.Contains(pattern, " ") {
				invalid(w, "request path must be canonical")
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead &&
				(strings.HasPrefix(r.URL.Path, "/v1/router/") || r.URL.Path == "/v1/outbounds" || strings.HasPrefix(r.URL.Path, "/v1/outbounds/")) &&
				pattern != "POST /v1/router/test" {
				s.managementMu.Lock()
				defer s.managementMu.Unlock()
			}
			mux.ServeHTTP(w, r)
			return
		}
		var methods []string
		probe := *r
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE"} {
			probe.Method = method
			if _, pattern := mux.Handler(&probe); pattern != "" {
				methods = append(methods, method)
			}
		}
		if len(methods) > 0 {
			w.Header().Set("Allow", strings.Join(methods, ", "))
			fail(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		missing(w, "endpoint not found")
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if s.config.Token != "" && strings.HasPrefix(r.URL.Path, "/v1/") && r.Header.Get("Origin") != "" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		routes.ServeHTTP(w, r)
	})
}
