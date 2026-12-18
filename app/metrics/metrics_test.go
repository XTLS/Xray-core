package metrics_test

import (
	"context"
	"encoding/json"
	stdnet "net"
	"net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/metrics"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	appstats "github.com/xtls/xray-core/app/stats"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

func TestMetricsCanRestartInSameProcess(t *testing.T) {
	for i := 0; i < 2; i++ {
		server := startMetricsTestServer(t)
		readMetricsVars(t, server)
		readMetricsPprof(t, server)
		if err := server.Close(); err != nil {
			t.Fatalf("failed to close metrics server: %v", err)
		}
	}
}

func TestMetricsCanRunMultipleInstancesInSameProcess(t *testing.T) {
	server1 := startMetricsTestServer(t)
	t.Cleanup(func() {
		_ = server1.Close()
	})
	server2 := startMetricsTestServer(t)
	t.Cleanup(func() {
		_ = server2.Close()
	})

	readMetricsVars(t, server1)
	readMetricsVars(t, server2)
}

func TestMetricsListenOnlyWithoutTagDoesNotRegisterOutbound(t *testing.T) {
	listen := pickMetricsListenAddress(t)
	server := startMetricsTestServerWithMetricsConfig(t, &metrics.Config{
		Listen: listen,
	})
	t.Cleanup(func() {
		_ = server.Close()
	})

	response, err := http.Get("http://" + listen + "/debug/vars")
	if err != nil {
		t.Fatalf("failed to read listen-only metrics: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("unexpected listen-only metrics status: %d", response.StatusCode)
	}

	outboundManager := server.OutboundManager()
	if handlers := outboundManager.ListHandlers(context.Background()); len(handlers) != 0 {
		t.Fatalf("listen-only metrics registered outbound handlers: got %d, want 0", len(handlers))
	}
}

func startMetricsTestServer(t *testing.T) *core.Instance {
	return startMetricsTestServerWithMetricsConfig(t, &metrics.Config{
		Tag: "metrics_out",
	})
}

func startMetricsTestServerWithMetricsConfig(t *testing.T, metricsConfig *metrics.Config) *core.Instance {
	t.Helper()

	server, err := core.New(metricsTestConfig(metricsConfig))
	if err != nil {
		t.Fatalf("failed to create metrics server: %v", err)
	}
	if err := server.Start(); err != nil {
		_ = server.Close()
		t.Fatalf("failed to start metrics server: %v", err)
	}
	return server
}

func metricsTestConfig(metricsConfig *metrics.Config) *core.Config {
	apps := []interface{}{
		&dispatcher.Config{},
		&proxyman.InboundConfig{},
		&proxyman.OutboundConfig{},
		&appstats.Config{},
		metricsConfig,
	}
	if metricsConfig.Tag != "" {
		apps = append(apps, &router.Config{
			Rule: []*router.RoutingRule{
				{
					Networks:  []xnet.Network{xnet.Network_TCP},
					TargetTag: &router.RoutingRule_Tag{Tag: metricsConfig.Tag},
				},
			},
		})
	}
	return &core.Config{App: apps}
}

func pickMetricsListenAddress(t *testing.T) string {
	t.Helper()

	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to pick metrics listen address: %v", err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

func readMetricsVars(t *testing.T, server *core.Instance) {
	t.Helper()

	response := requestMetrics(t, server, "/debug/vars")

	if response.StatusCode != http.StatusOK {
		t.Fatalf("unexpected metrics vars status: %d", response.StatusCode)
	}

	var payload map[string]interface{}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatalf("failed to decode metrics vars: %v", err)
	}
	if _, found := payload["stats"]; !found {
		t.Fatal("metrics vars missing stats")
	}
	if _, found := payload["observatory"]; !found {
		t.Fatal("metrics vars missing observatory")
	}
}

func readMetricsPprof(t *testing.T, server *core.Instance) {
	t.Helper()

	response := requestMetrics(t, server, "/debug/pprof/goroutine?debug=1")

	if response.StatusCode != http.StatusOK {
		t.Fatalf("unexpected metrics pprof status: %d", response.StatusCode)
	}
}

func requestMetrics(t *testing.T, server *core.Instance, path string) *http.Response {
	t.Helper()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (stdnet.Conn, error) {
			return core.Dial(ctx, server, xnet.TCPDestination(xnet.LocalHostIP, 80))
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Get("http://metrics" + path)
	if err != nil {
		t.Fatalf("metrics request failed: %v", err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}
