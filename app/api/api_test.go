package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	statsapp "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
)

func testAPI(t *testing.T, token string, apps ...interface{}) (*Server, http.Handler) {
	t.Helper()
	instance, err := core.New(&core.Config{App: apps})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := instance.Close(); err != nil {
			t.Error(err)
		}
	})
	server := &Server{instance: instance}
	server.config.Token = token
	server.started = time.Now()
	return server, server.handler()
}

func call(t *testing.T, handler http.Handler, method, path, body, token string, status int) []byte {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != status {
		t.Fatalf("%s %s: got %d, want %d: %s", method, path, res.Code, status, res.Body)
	}
	if !strings.HasPrefix(res.Header().Get("Content-Type"), "application/json") || !json.Valid(res.Body.Bytes()) {
		t.Fatalf("%s %s: unexpected response %q", method, path, res.Body)
	}
	return res.Body.Bytes()
}

func TestAPIAuthenticationAndOptionalFeatures(t *testing.T) {
	_, handler := testAPI(t, "test-token")
	for _, tc := range []struct {
		method, path, token string
		status              int
		code                string
	}{
		{"GET", "/v1/system/status", "", 401, "unauthorized"},
		{"GET", "/v1/system/status", "wrong", 401, "unauthorized"},
		{"GET", "/v1/system/status?token=test-token", "", 401, "unauthorized"},
		{"GET", "/v1/ws/routing?token=test-token", "", 401, "unauthorized"},
		{"GET", "/v1/system/status", "test-token", 200, ""},
		{"GET", "/v1/system/version", "test-token", 200, ""},
		{"GET", "/v1/observatory/status", "test-token", 404, "not_found"},
		{"POST", "/v1/log/restart", "test-token", 404, "not_found"},
		{"GET", "/v1/router/rules", "test-token", 404, "not_found"},
		{"GET", "/v1/router/balancers", "test-token", 404, "not_found"},
		{"GET", "/v1/ws/routing", "test-token", 404, "not_found"},
		{"GET", "/v1/stats/traffic", "test-token", 404, "not_found"},
		{"GET", "/v1/stats/counters", "test-token", 404, "not_found"},
		{"GET", "/v1/stats/online", "test-token", 404, "not_found"},
		{"GET", "/v1/nope", "test-token", 404, "not_found"},
		{"PATCH", "/v1/system/status", "test-token", 405, "method_not_allowed"},
	} {
		t.Run(tc.method+tc.path+"/"+tc.code, func(t *testing.T) {
			data := call(t, handler, tc.method, tc.path, "", tc.token, tc.status)
			if tc.code != "" {
				var response struct {
					Error struct{ Code, Message string }
				}
				if err := json.Unmarshal(data, &response); err != nil || response.Error.Code != tc.code || response.Error.Message == "" {
					t.Fatalf("expected error %q, got %s", tc.code, data)
				}
			}
		})
	}
}

func TestAPITrafficAndCounters(t *testing.T) {
	server, h := testAPI(t, "", &statsapp.Config{})
	manager := server.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	for name, value := range map[string]int64{
		"inbound>>>front>>>traffic>>>uplink":              30,
		"outbound>>>direct>>>traffic>>>downlink":          22,
		"user>>>a>>>tag@example.org>>>traffic>>>uplink":   15,
		"user>>>a>>>tag@example.org>>>traffic>>>downlink": 17,
		"custom>>>value": 9,
	} {
		c, err := manager.RegisterCounter(name)
		if err != nil {
			t.Fatal(err)
		}
		c.Add(value)
	}
	type trafficResponse struct {
		SampledAt time.Time
		Items     []trafficItem
	}
	var traffic trafficResponse
	data := call(t, h, "GET", "/v1/stats/traffic?scope=user&name=a%3E%3E%3Etag%40example.org", "", "", 200)
	if err := json.Unmarshal(data, &traffic); err != nil {
		t.Fatal(err)
	}
	if traffic.SampledAt.IsZero() || len(traffic.Items) != 1 || traffic.Items[0] != (trafficItem{"user", "a>>>tag@example.org", 15, 17}) {
		t.Fatalf("unexpected traffic %s", data)
	}
	call(t, h, "GET", "/v1/stats/traffic?scope=bogus", "", "", 400)
	data = call(t, h, "POST", "/v1/stats/traffic/reset", `{"scope":"user","names":["a>>>tag@example.org"]}`, "", 200)
	if err := json.Unmarshal(data, &traffic); err != nil || len(traffic.Items) != 1 || traffic.Items[0].Downlink != 17 {
		t.Fatalf("unexpected traffic reset %s", data)
	}
	if got := manager.GetCounter("user>>>a>>>tag@example.org>>>traffic>>>uplink").Value(); got != 0 {
		t.Fatalf("counter after reset: %d", got)
	}
	if got := manager.GetCounter("inbound>>>front>>>traffic>>>uplink").Value(); got != 30 {
		t.Fatalf("unselected counter changed: %d", got)
	}
	data = call(t, h, "GET", "/v1/stats/counters?pattern=regex%3A%5Ecustom", "", "", 200)
	var counters struct{ Items []counterItem }
	if err := json.Unmarshal(data, &counters); err != nil || len(counters.Items) != 1 ||
		counters.Items[0] != (counterItem{"custom>>>value", 9}) {
		t.Fatalf("unexpected counters %s", data)
	}
	call(t, h, "POST", "/v1/stats/counters/reset", `{"pattern":"regex:["}`, "", 400)
	call(t, h, "POST", "/v1/stats/counters/reset", `{"pattern":"custom>>>"}`, "", 200)
	if manager.GetCounter("custom>>>value").Value() != 0 {
		t.Fatal("raw counter was not reset")
	}
}

func TestAPIConcurrentCounterReset(t *testing.T) {
	server, h := testAPI(t, "", &statsapp.Config{})
	manager := server.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	counter, err := manager.RegisterCounter("concurrent")
	if err != nil {
		t.Fatal(err)
	}
	const increments = 2000
	samples := make(chan int64, 2)
	var group sync.WaitGroup
	group.Go(func() {
		for i := 0; i < increments; i++ {
			counter.Add(1)
		}
	})
	for range 2 {
		group.Go(func() {
			req := httptest.NewRequest(http.MethodPost, "/v1/stats/counters/reset", strings.NewReader(`{"pattern":"concurrent"}`))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			var value struct{ Items []counterItem }
			if err := json.Unmarshal(rec.Body.Bytes(), &value); err != nil || rec.Code != 200 || len(value.Items) != 1 {
				t.Errorf("invalid reset response: %d %s", rec.Code, rec.Body)
				return
			}
			samples <- value.Items[0].Value
		})
	}
	group.Wait()
	close(samples)
	total := counter.Value()
	for sample := range samples {
		total += sample
	}
	if total != increments {
		t.Fatalf("counter increments lost or double counted: got %d, want %d", total, increments)
	}
}

func TestAPIOnlineSnapshot(t *testing.T) {
	server, h := testAPI(t, "", &statsapp.Config{})
	manager := server.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	active, err := manager.RegisterOnlineMap("user>>>user/a@example.org>>>online")
	if err != nil {
		t.Fatal(err)
	}
	active.AddIP("198.51.100.10")
	active.AddIP("198.51.100.10")
	active.AddIP("198.51.100.11")
	active.RemoveIP("198.51.100.10")
	if _, err := manager.RegisterOnlineMap("user>>>offline@example.org>>>online"); err != nil {
		t.Fatal(err)
	}
	data := call(t, h, "GET", "/v1/stats/online", "", "", 200)
	if string(bytes.TrimSpace(data)) != `[{"email":"user/a@example.org","ipCount":2}]` {
		t.Fatalf("unexpected online list %s", data)
	}
	data = call(t, h, "GET", "/v1/stats/online/user%2Fa%40example.org", "", "", 200)
	var result onlineUser
	if err := json.Unmarshal(data, &result); err != nil || result.IPCount != 2 || result.IPs == nil ||
		(*result.IPs)[0].IP != "198.51.100.10" || (*result.IPs)[0].LastSeen == 0 {
		t.Fatalf("unexpected online detail %s", data)
	}
	call(t, h, "GET", "/v1/stats/online/missing", "", "", 404)
}

func TestAPIBoundedRoutingChannel(t *testing.T) {
	manager, err := statsapp.NewManager(context.Background(), &statsapp.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	channel, err := manager.GetOrRegisterChannel(statsapp.RoutingChannelName)
	if err != nil {
		t.Fatal(err)
	}
	slow, err := channel.Subscribe()
	if err != nil {
		t.Fatal(err)
	}
	quick, err := channel.Subscribe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for n := range 4096 {
			channel.Publish(context.Background(), n)
			select {
			case got := <-quick:
				if got != n {
					done <- errors.New("quick subscriber missed an event")
					return
				}
			default:
				done <- errors.New("quick subscriber did not receive event")
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("slow subscriber blocked the publisher")
	}
	if len(slow) != 128 {
		t.Fatalf("queued %d events, want 128", len(slow))
	}
	if got := <-slow; got != 4096-128 {
		t.Fatalf("oldest queued event is %v, want %d", got, 4096-128)
	}
}

func TestAPIDecode(t *testing.T) {
	_, h := testAPI(t, "", &statsapp.Config{})
	for _, body := range []string{
		`null`, `[]`, `{"pattern":1}`, `{}{}`, `{"pattern":`,
		`{"pattern":"` + strings.Repeat("x", 4<<20),
	} {
		call(t, h, "POST", "/v1/stats/counters/reset", body, "", 400)
	}
	// Resetting all counters is also supported.
	res := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/stats/counters/reset", strings.NewReader("  {}\n"))
	h.ServeHTTP(res, req)
	if res.Code != 200 {
		t.Fatal(res.Body)
	}
	if _, err := io.ReadAll(res.Result().Body); err != nil {
		t.Fatal(err)
	}
}
