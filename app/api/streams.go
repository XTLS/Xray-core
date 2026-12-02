package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/infra/conf"
)

func (s *Server) upgrade(w http.ResponseWriter, r *http.Request) (*websocket.Conn, error) {
	upgrader := websocket.Upgrader{
		HandshakeTimeout: 5 * time.Second,
		Error: func(w http.ResponseWriter, r *http.Request, status int, err error) {
			fail(w, status, "invalid_request", "WebSocket upgrade rejected")
		},
	}
	upgrader.CheckOrigin = func(r *http.Request) bool {
		if s.config.Token != "" || r.Header.Get("Origin") == "" {
			return true
		}
		origin, err := url.Parse(r.Header.Get("Origin"))
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		return err == nil && origin.Scheme == scheme && strings.EqualFold(origin.Host, r.Host)
	}
	return upgrader.Upgrade(w, r, nil)
}

func readStream(conn *websocket.Conn, message func([]byte)) <-chan struct{} {
	conn.SetReadLimit(1024)
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	})
	disconnected := make(chan struct{})
	go func() {
		defer close(disconnected)
		for {
			kind, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if message != nil && kind == websocket.TextMessage {
				message(data)
			}
		}
	}()
	return disconnected
}

func writeStream(conn *websocket.Conn, value any) error {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return conn.WriteJSON(value)
}

func pingStream(conn *websocket.Conn) error {
	return conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second))
}

func validLogLevel(level string) bool {
	switch level {
	case "debug", "info", "warning", "error":
		return true
	default:
		return false
	}
}

func (s *Server) logStream(w http.ResponseWriter, r *http.Request) {
	logger := s.logger(w)
	if logger == nil {
		return
	}
	level := strings.ToLower(r.URL.Query().Get("level"))
	if level == "" {
		level = "info"
	}
	if !validLogLevel(level) {
		invalid(w, "invalid log level")
		return
	}
	parse := func(level string) log.Severity { return (&conf.LogConfig{LogLevel: level}).Build().ErrorLogLevel }
	sub := logger.Subscribe(parse(level))
	defer logger.Unsubscribe(sub)
	conn, err := s.upgrade(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	disconnected := readStream(conn, func(data []byte) {
		var input struct {
			Level string `json:"level"`
		}
		if json.Unmarshal(data, &input) == nil && validLogLevel(strings.ToLower(input.Level)) {
			logger.SetSubscriptionLevel(sub, parse(input.Level))
		}
	})
	pings := time.NewTicker(25 * time.Second)
	defer pings.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-disconnected:
			return
		case <-pings.C:
			if pingStream(conn) != nil {
				return
			}
		case entry := <-sub.Events():
			if writeStream(conn, entry) != nil {
				return
			}
		}
	}
}

func (s *Server) trafficStream(w http.ResponseWriter, r *http.Request) {
	manager := s.stats(w)
	if manager == nil {
		return
	}
	query := r.URL.Query()
	scope := query.Get("scope")
	if scope == "" {
		scope = "all"
	}
	if !validScope(scope) {
		invalid(w, "scope must be all, inbound, outbound or user")
		return
	}
	ms := 1000
	if query.Has("intervalMs") {
		var err error
		ms, err = strconv.Atoi(query.Get("intervalMs"))
		if err != nil || ms < 1 || ms > 86400000 {
			invalid(w, "intervalMs must be between 1 and 86400000")
			return
		}
	}
	names := make(map[string]struct{})
	if name := query.Get("name"); name != "" {
		names[name] = struct{}{}
	}
	conn, err := s.upgrade(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	disconnected := readStream(conn, nil)
	ticks := time.NewTicker(time.Duration(ms) * time.Millisecond)
	defer ticks.Stop()
	pings := time.NewTicker(25 * time.Second)
	defer pings.Stop()
	previous := make(map[trafficKey]trafficItem)
	for _, item := range sampleTraffic(manager, scope, names, false) {
		previous[trafficKey{item.Scope, item.Name}] = item
	}
	last := time.Now()
	// The ticker coalesces pending ticks. A stalled write times out without
	// accumulating snapshots or blocking any counter updates.
	for {
		select {
		case <-r.Context().Done():
			return
		case <-disconnected:
			return
		case <-pings.C:
			if pingStream(conn) != nil {
				return
			}
		case <-ticks.C:
			now := time.Now()
			window := now.Sub(last)
			items := make([]fields, 0)
			next := make(map[trafficKey]trafficItem)
			for _, item := range sampleTraffic(manager, scope, names, false) {
				key := trafficKey{item.Scope, item.Name}
				before := previous[key]
				delta := func(total, baseline int64) float64 {
					if total < baseline {
						baseline = 0
					}
					return float64(total-baseline) / window.Seconds()
				}
				items = append(items, fields{
					"scope": item.Scope, "name": item.Name,
					"uplinkRate": delta(item.Uplink, before.Uplink), "downlinkRate": delta(item.Downlink, before.Downlink),
					"uplinkTotal": item.Uplink, "downlinkTotal": item.Downlink,
				})
				next[key] = item
			}
			if writeStream(conn, fields{"sampledAt": now.UTC(), "windowMs": window.Milliseconds(), "items": items}) != nil {
				return
			}
			previous, last = next, now
		}
	}
}
