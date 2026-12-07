package scenarios

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	dnswire "github.com/miekg/dns"
	"github.com/xtls/xray-core/app/router"
	xerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

const apiToken = "scenario-management-token"

func startAPIConfig(t *testing.T, text string) *core.Instance {
	t.Helper()
	config, err := core.LoadConfig("json", strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { CloseServer(instance) })
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	return instance
}

func apiRequest(t *testing.T, client *http.Client, server, token, method, path, body string, status int) []byte {
	t.Helper()
	req, err := http.NewRequest(method, server+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if method == http.MethodHead {
		if resp.StatusCode != status || len(data) != 0 {
			t.Fatalf("%s %s: want status %d and an empty body, got %d %q", method, path, status, resp.StatusCode, data)
		}
		return data
	}
	if resp.StatusCode != status || !json.Valid(data) {
		t.Fatalf("%s %s: want status %d and JSON, got %d %s", method, path, status, resp.StatusCode, data)
	}
	return data
}

func apiPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func jsonContains(t *testing.T, data []byte, want string) {
	t.Helper()
	if !bytes.Contains(data, []byte(want)) {
		t.Fatalf("want %q in %s", want, data)
	}
}

func TestAPIManagement(t *testing.T) {
	webhooks := make(chan struct{}, 4)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case webhooks <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(webhook.Close)

	apiAddress := fmt.Sprintf("127.0.0.1:%d", apiPort(t))
	tagPort := apiPort(t)
	startAPIConfig(t, fmt.Sprintf(`{
		"api":{"listen":%q,"tag":"management","token":%q},
		"log":{"loglevel":"warning"},
		"stats":{},
		"policy":{"system":{"statsInboundUplink":true,"statsInboundDownlink":true}},
		"observatory":{},
		"inbounds":[{"tag":"tag-input","protocol":"tunnel","listen":"127.0.0.1","port":%d,
			"settings":{"address":"api.test","port":80,"network":"tcp"}}],
		"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
		"routing":{"balancers":[{"tag":"choose","selector":["edge"],"strategy":{"type":"roundRobin"}}],
			"rules":[{"ruleTag":"tag-rule","inboundTag":["tag-input"],"outboundTag":"management","webhook":{"url":%q}}]}
	}`, apiAddress, apiToken, tagPort, webhook.URL))
	client := &http.Client{Timeout: 5 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	server := "http://" + apiAddress
	call := func(method, path, body string, status int) []byte {
		t.Helper()
		return apiRequest(t, client, server, apiToken, method, "/v1"+path, body, status)
	}

	apiRequest(t, client, server, "", "GET", "/v1/system/status", "", 401)
	jsonContains(t, call("GET", "/system/status", "", 200), `"version":"`+core.Version()+`"`)
	jsonContains(t, call("GET", "/system/version", "", 200), core.Version())
	call("POST", "/log/restart", "", 200)
	data := call("GET", "/observatory/status", "", 200)
	if string(bytes.TrimSpace(data)) != "[]" {
		t.Fatalf("unexpected empty observation response %s", data)
	}
	call("GET", "/observatory/status?tag=missing", "", 404)

	// Outbound management treats the virtual API endpoint as internal and
	// requires an explicit switch before deleting the serving default.
	data = call("GET", "/outbounds", "", 200)
	jsonContains(t, data, `"tag":"direct"`)
	if bytes.Contains(data, []byte("management")) {
		t.Fatalf("virtual outbound exposed: %s", data)
	}
	call("GET", "/outbounds/management", "", 404)
	call("DELETE", "/outbounds/management", "", 404)
	call("DELETE", "/outbounds/direct", "", 409)
	call("PUT", "/router/default-outbound", `{"tag":"management"}`, 404)
	call("POST", "/outbounds", `{"tag":"edge-a","protocol":"freedom"}`, 201)
	call("POST", "/outbounds", `{"tag":"edge-a","protocol":"freedom"}`, 409)
	call("POST", "/outbounds", `{"tag":"edge-b","protocol":"blackhole"}`, 201)
	call("PUT", "/router/default-outbound", `{"tag":"edge-a"}`, 200)
	jsonContains(t, call("GET", "/router/default-outbound", "", 200), `"tag":"edge-a"`)
	call("PUT", "/outbounds/edge-a", `{"protocol":"unknown"}`, 400)
	jsonContains(t, call("GET", "/outbounds/edge-a", "", 200), `"protocol":"freedom"`)
	call("PUT", "/outbounds/edge-a", `{"protocol":"blackhole"}`, 200)
	jsonContains(t, call("GET", "/outbounds/edge-a", "", 200), `"isDefault":true`)
	call("DELETE", "/outbounds/edge-a", "", 409)
	call("PUT", "/router/default-outbound", `{"tag":"direct"}`, 200)

	// Subscribe before issuing real routed HTTP traffic. The first event must
	// describe the real request rather than a route test.
	wsURL := "ws://" + apiAddress + "/v1/ws/routing"
	_, rejected, err := websocket.DefaultDialer.Dial(wsURL+"?token=wrong", nil)
	if err == nil || rejected == nil || rejected.StatusCode != 401 {
		t.Fatalf("expected unauthorized WebSocket: %v", err)
	}
	rejected.Body.Close()
	ws, _, err := websocket.DefaultDialer.Dial(wsURL+"?token="+url.QueryEscape(apiToken), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.Close() })
	call("POST", "/router/rules", `{"ruleTag":"diagnostic","inboundTag":["test"],"balancerTag":"choose","append":false}`, 201)
	call("POST", "/router/rules", `{"ruleTag":"diagnostic","inboundTag":["test"],"balancerTag":"choose"}`, 409)
	var rules []router.RuleSummary
	if err := json.Unmarshal(call("GET", "/router/rules", "", 200), &rules); err != nil || len(rules) != 2 ||
		rules[0].RuleTag != "diagnostic" || rules[0].BalancerTag != "choose" || len(rules[0].Conditions) != 1 {
		t.Fatalf("unexpected ordered rules: %+v, %v", rules, err)
	}
	testInput := `{"inboundTag":"test","target":"example.org:443","source":"127.0.0.1:1234","network":"tcp"}`
	for range 3 {
		data = call("POST", "/router/test", testInput, 200)
		jsonContains(t, data, `"outboundGroupTags":["choose"]`)
		jsonContains(t, data, `"outboundTag":"edge-a"`)
	}
	jsonContains(t, call("GET", "/router/balancers", "", 200), `"candidates":["edge-a","edge-b"]`)
	call("PUT", "/router/balancers/choose/override", `{"target":"edge-b"}`, 200)
	call("PUT", "/router/rules", `{"rules":[{"ruleTag":"invalid","balancerTag":"missing","inboundTag":["test"]}]}`, 400)
	jsonContains(t, call("POST", "/router/test", testInput, 200), `"outboundTag":"edge-b"`)
	// PUT retains both the balancer and its live override.
	call("PUT", "/router/rules", fmt.Sprintf(`{"rules":[
		{"ruleTag":"tag-rule","inboundTag":["tag-input"],"outboundTag":"management","webhook":{"url":%q}},
		{"ruleTag":"replaced","inboundTag":["test"],"balancerTag":"choose"}]}`, webhook.URL), 200)
	jsonContains(t, call("GET", "/router/balancers/choose", "", 200), `"override":"edge-b"`)
	call("PUT", "/router/balancers/choose/override", `{"target":""}`, 200)
	call("DELETE", "/router/rules/replaced", "", 200)
	call("DELETE", "/router/rules/replaced", "", 404)
	call("POST", "/router/test", testInput, 404)
	call("POST", "/router/test", `{"inboundTag":"tag-input","target":"api.test:80","source":"192.0.2.1"}`, 200)

	apiRequest(t, client, fmt.Sprintf("http://127.0.0.1:%d", tagPort), apiToken, "GET", "/v1/system/version", "", 200)
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	var event router.RoutingEvent
	if err := ws.ReadJSON(&event); err != nil {
		t.Fatal(err)
	}
	if event.RuleTag != "tag-rule" || event.InboundTag != "tag-input" || event.OutboundTag != "management" ||
		event.Target != "api.test:80" || strings.HasPrefix(event.Source, "192.0.2.1") || event.Time.IsZero() {
		t.Fatalf("unexpected routing event %+v", event)
	}
	select {
	case <-webhooks:
	case <-time.After(5 * time.Second):
		t.Fatal("live route did not send a webhook")
	}
	// Retiring the rule waits for in-flight webhooks. Exactly one should have
	// been sent, even though route testing matched the same webhook rule.
	call("DELETE", "/router/rules/tag-rule", "", 200)
	select {
	case <-webhooks:
		t.Fatal("route test sent a webhook")
	default:
	}
	jsonContains(t, call("GET", "/stats/traffic?scope=inbound&name=tag-input", "", 200), `"name":"tag-input"`)
	data = call("POST", "/stats/traffic/reset", `{"scope":"inbound","names":["tag-input"]}`, 200)
	if bytes.Contains(data, []byte(`"uplink":0`)) {
		t.Fatalf("real HTTP request was not counted: %s", data)
	}

	// A WebSocket can also travel through the virtual outbound.
	ws.Close()
	call("POST", "/router/rules", `{"ruleTag":"tag-stream","inboundTag":["tag-input"],"outboundTag":"management"}`, 201)
	tagURL := fmt.Sprintf("127.0.0.1:%d", tagPort)
	auth := http.Header{"Authorization": []string{"Bearer " + apiToken}}
	routed, _, err := websocket.DefaultDialer.Dial("ws://"+tagURL+"/v1/ws/routing", auth)
	if err != nil {
		t.Fatal(err)
	}
	defer routed.Close()
	apiRequest(t, client, "http://"+tagURL, apiToken, "GET", "/v1/system/status", "", 200)
	_ = routed.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := routed.ReadJSON(&event); err != nil || event.RuleTag != "tag-stream" {
		t.Fatalf("unexpected routed WebSocket event %+v, %v", event, err)
	}

	testAPIUsers(t, call)
}

func testAPIUsers(t *testing.T, call func(string, string, string, int) []byte) {
	t.Helper()
	const (
		email = "alice/api@example.org"
		oldID = "de305d54-75b4-431b-adb2-eb6b9e546014"
		newID = "3393ee61-b54d-4a1c-af30-303bce19ce99"
		users = "/inbounds/live/users"
	)
	port := apiPort(t)
	path := users + "/" + url.PathEscape(email)
	conf := fmt.Sprintf(`{"tag":"live","protocol":"vless","listen":"127.0.0.1","port":%d,"settings":{"decryption":"none","users":[]}}`, port)
	call("POST", "/inbounds", conf, 201)
	call("POST", "/inbounds", conf, 409)
	jsonContains(t, call("GET", "/inbounds", "", 200), `"protocol":"vless"`)
	call("GET", "/inbounds/tag-input/users", "", 501)
	call("GET", "/inbounds/missing", "", 404)
	call("GET", "/inbounds/live", "", 200)
	call("POST", users, fmt.Sprintf(`{"email":%q,"id":%q}`, email, oldID), 201)
	data := call("POST", users, fmt.Sprintf(`{"users":[{"email":"duplicate","id":%q},{"email":"bob","id":"bob-passphrase"},null]}`, oldID), 201)
	jsonContains(t, data, `"succeeded":1`)
	jsonContains(t, data, `"code":"conflict"`)
	jsonContains(t, data, `"code":"invalid_request"`)
	jsonContains(t, call("GET", users+"/count", "", 200), `"count":2`)
	for _, query := range []string{"?email=" + url.QueryEscape(email), "?keyword=ALICE"} {
		data := call("GET", users+query, "", 200)
		jsonContains(t, data, email)
		if bytes.Contains(data, []byte(oldID)) || bytes.Contains(data, []byte("bob-passphrase")) {
			t.Fatalf("user credentials exposed: %s", data)
		}
	}
	call("GET", users+"?email=absent", "", 404)
	call("PUT", path, `{"id":"bob-passphrase"}`, 409)

	// A failed bind restores the old listener and the users added at runtime.
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	conflict := strings.Replace(conf, fmt.Sprintf(`"port":%d`, port), fmt.Sprintf(`"port":%d`, busy.Addr().(*net.TCPAddr).Port), 1)
	call("PUT", "/inbounds/live", conflict, 409)
	jsonContains(t, call("GET", users+"/count", "", 200), `"count":2`)

	echo := tcp.Server{MsgProcessor: xor}
	target, err := echo.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()

	connect := func(id string) error {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		config, err := core.LoadConfig("json", strings.NewReader(fmt.Sprintf(`{
			"log":{"loglevel":"none"},"outbounds":[{"protocol":"vless",
				"settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":"none"}}]
		}`, port, id)))
		if err != nil {
			t.Fatal(err)
		}
		// A tunnel client is a separate Xray instance, as it would be on the wire.
		proxyClient, err := core.New(config)
		if err != nil {
			t.Fatal(err)
		}
		defer proxyClient.Close()
		if err := proxyClient.Start(); err != nil {
			t.Fatal(err)
		}
		conn, err := core.Dial(ctx, proxyClient, target)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		message := []byte("credential rotation")
		if _, err := conn.Write(message); err != nil {
			return err
		}
		data := make([]byte, len(message))
		read := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(conn, data)
			read <- err
		}()
		select {
		case err := <-read:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
		if !bytes.Equal(data, xor(message)) {
			t.Fatalf("unexpected proxied payload %x", data)
		}
		return nil
	}
	if err := connect(oldID); err != nil {
		t.Fatalf("old credential rejected before replacement: %v", err)
	}
	call("PUT", path, fmt.Sprintf(`{"id":%q,"level":3}`, newID), 200)
	jsonContains(t, call("GET", users+"?email="+url.QueryEscape(email), "", 200), `"level":3`)
	if err := connect(newID); err != nil {
		t.Fatalf("new credential rejected after replacement: %v", err)
	}
	if err := connect(oldID); err == nil {
		t.Fatal("old credential accepted after replacement")
	}
	call("DELETE", path, "", 200)
	call("DELETE", path, "", 404)
	data = call("POST", users+"/batch-delete", `{"emails":["bob","absent"]}`, 200)
	jsonContains(t, data, `"succeeded":1`)
	jsonContains(t, data, `"code":"not_found"`)
	call("PUT", "/inbounds/live", conf, 200)
	call("DELETE", "/inbounds/live", "", 200)
	call("GET", "/inbounds/live", "", 404)
}

func TestAPIUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix socket mode bits")
	}
	dir, err := os.MkdirTemp("", "xapi")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	for _, tc := range []struct {
		name, prefix, suffix string
		mode                 os.FileMode
	}{
		{name: "default", prefix: "unix:", mode: 0o600},
		{name: "group", suffix: ",0660", mode: 0o660},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(dir, tc.name+".sock")
			testAPIUnixListen(t, socket, tc.prefix+socket+tc.suffix, tc.mode)
		})
	}
}

func testAPIUnixListen(t *testing.T, socket, listen string, mode os.FileMode) {
	t.Helper()
	instance := startAPIConfig(t, fmt.Sprintf(`{"api":{"listen":%q,"token":%q}}`, listen, apiToken))
	info, err := os.Stat(socket)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != mode {
		t.Fatalf("socket permission = %04o, want %04o", got, mode)
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	apiRequest(t, client, "http://unix", apiToken, "GET", "/v1/system/status", "", 200)
	apiRequest(t, client, "http://unix", apiToken, "GET", "/v1/stats/traffic", "", 404)
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Unix socket remains after shutdown: %v", err)
	}
}

func TestAPIStageOne(t *testing.T) {
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(probe.Close)
	forwardPort := apiPort(t)
	probeTarget, err := url.Parse(probe.URL)
	if err != nil {
		t.Fatal(err)
	}
	address := fmt.Sprintf("127.0.0.1:%d", apiPort(t))
	instance := startAPIConfig(t, fmt.Sprintf(`{
  "api":{"listen":%q,"token":%q,"tag":"management"},
  "dns":{"hosts":{"match.test":"192.0.2.1"}},
  "observatory":{"subjectSelector":["direct"],"probeUrl":%q},
  "stats":{},"policy":{},"log":{"loglevel":"warning"},
  "inbounds":[{"tag":"forward","protocol":"tunnel","listen":"127.0.0.1","port":%d,
   "settings":{"address":%q,"port":%s,"network":"tcp"}}],
  "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"default","protocol":"freedom"}],
  "routing":{"domainStrategy":"IPIfNonMatch","rules":[{"ruleTag":"ip","ip":["192.0.2.1"],"outboundTag":"default"}]}
 }`, address, apiToken, probe.URL, forwardPort, probeTarget.Hostname(), probeTarget.Port()))
	client := &http.Client{Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	call := func(method, path, body string, status int) []byte {
		t.Helper()
		return apiRequest(t, client, "http://"+address, apiToken, method, "/v1"+path, body, status)
	}

	call("POST", "/system/gc", "", 200)
	call("POST", "/geodata/reload", "", 200)
	status := call("GET", "/system/status", "", 200)
	for _, key := range []string{"totalAllocBytes", "mallocs", "frees", "liveObjects", "pauseTotalNs"} {
		jsonContains(t, status, fmt.Sprintf("%q:", key))
	}

	jsonContains(t, call("GET", "/outbounds/default", "", 200), `"tag":"default"`)
	call("PUT", "/outbounds/default", `{"protocol":"freedom"}`, 200)
	jsonContains(t, call("DELETE", "/outbounds/default", "", 409), `routing rule`)
	jsonContains(t, call("POST", "/router/test", `{"target":"match.test:443"}`, 200), `"resolvedIps":["192.0.2.1"]`)
	call("POST", "/router/test", `{"target":"match.test:443","resolveDns":false}`, 404)
	call("PUT", "/router/rules", `{"rules":[]}`, 200)
	call("PUT", "/router/balancers/edge", `{"selector":["direct"],"fallbackTag":"default"}`, 200)
	call(http.MethodHead, "/router/balancers/edge", "", http.StatusOK)
	jsonContains(t, call("DELETE", "/outbounds/default", "", 409), `fallbackTag`)
	call("POST", "/router/rules", `{"ruleTag":"using","inboundTag":["test"],"balancerTag":"edge"}`, 201)
	jsonContains(t, call("DELETE", "/router/balancers/edge", "", 409), `using`)
	call("PUT", "/router/balancers/edge", `{"selector":["default"]}`, 200)
	jsonContains(t, call("POST", "/router/test", `{"inboundTag":"test"}`, 200), `"outboundTag":"default"`)

	call("PUT", "/router/rules", `{"rules":[],"balancers":[]}`, 200)
	call("GET", "/router/balancers/edge", "", 404)
	call("PUT", "/router/balancers/edge", `{"selector":["direct"]}`, 200)
	call("PUT", "/router/balancers/edge/override", `{"target":"default"}`, 200)
	jsonContains(t, call("DELETE", "/outbounds/default", "", 409), `override`)
	call("DELETE", "/router/balancers/edge", "", 200)
	call("POST", "/outbounds", `{"tag":"dial","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"default"}}}`, 201)
	jsonContains(t, call("DELETE", "/outbounds/default", "", 409), `dialerProxy`)
	call("DELETE", "/outbounds/dial", "", 200)
	call("DELETE", "/outbounds/default", "", 200)
	jsonContains(t, call("GET", "/router/default-outbound", "", 200), `"tag":"direct"`)

	port := apiPort(t)
	call("POST", "/inbounds", fmt.Sprintf(`{"tag":"reverse-users","listen":"127.0.0.1","port":%d,
  "protocol":"vless","settings":{"decryption":"none","clients":[]}}`, port), 201)
	call("POST", "/inbounds/reverse-users/users", `{"id":"c804598a-c5d4-40d5-bcaa-a6466759e8bb","email":"reverse@example.test","reverse":{"tag":"management"}}`, 201)
	call("DELETE", "/inbounds/reverse-users/users/reverse@example.test", "", 200)
	manager := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if manager.GetHandler("management") == nil {
		t.Fatal("removing a VLESS user removed the virtual API outbound")
	}

	jsonContains(t, call("POST", "/observatory/probe", "", 200), `"alive":true`)
	jsonContains(t, call("POST", "/observatory/probe", `{"tags":["direct"]}`, 200), `"outboundTag":"direct"`)
	call("POST", "/observatory/probe", `{"tags":["missing"]}`, 404)

	jsonContains(t, call("GET", "/dns/hosts", "", 200), `"match.test":"192.0.2.1"`)
	call("PUT", "/dns/hosts", `{"match.test":["198.51.100.1","2001:db8::1"]}`, 200)
	jsonContains(t, call("POST", "/dns/query", `{"domain":"match.test","ipv4":true,"ipv6":false}`, 200), `"ips":["198.51.100.1"]`)
	call("POST", "/dns/cache/clear", "", 200)
	call("PUT", "/dns/hosts", `{"match.test":null}`, 400)
	jsonContains(t, call("GET", "/dns/hosts", "", 200), `"2001:db8::1"`)

	call("PUT", "/policy/levels/7", `{"handshake":12,"statsUserOnline":true}`, 200)
	jsonContains(t, call("GET", "/policy", "", 200), `"handshake":12`)
	call("PUT", "/policy/system", `{"statsOutboundUplink":true}`, 200)
	jsonContains(t, call("GET", "/policy", "", 200), `"statsOutboundUplink":true`)
	forward := func() {
		t.Helper()
		req, err := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d", forwardPort), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Close = true
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 204 {
			t.Fatalf("forwarded request returned %d", resp.StatusCode)
		}
	}
	forward()
	liveTraffic := func() int64 {
		t.Helper()
		var snapshot struct{ Items []struct{ Uplink int64 } }
		data := call("GET", "/stats/traffic?scope=outbound&name=direct", "", 200)
		if err := json.Unmarshal(data, &snapshot); err != nil || len(snapshot.Items) != 1 {
			t.Fatalf("unexpected traffic data: %s", data)
		}
		return snapshot.Items[0].Uplink
	}
	if before := liveTraffic(); before == 0 {
		t.Fatal("system policy did not enable counters on an existing handler")
	} else {
		call("PUT", "/policy/system", `{}`, 200)
		forward()
		if after := liveTraffic(); after != before {
			t.Fatalf("disabled counter advanced from %d to %d", before, after)
		}
	}

	call("DELETE", "/policy/levels/7", "", 200)
	call("DELETE", "/policy/levels/7", "", 404)
	if bytes.Contains(call("GET", "/policy", "", 200), []byte(`"7":`)) {
		t.Fatal("deleted policy was still present")
	}

	counters := instance.GetFeature(stats.ManagerType()).(stats.Manager)
	counter, err := counters.RegisterCounter("user>>>alice@example.test>>>traffic>>>uplink")
	if err != nil {
		t.Fatal(err)
	}
	counter.Add(42)
	online, err := counters.RegisterOnlineMap("user>>>alice@example.test>>>online")
	if err != nil {
		t.Fatal(err)
	}
	online.AddIP("198.51.100.25")
	for _, path := range []string{
		"/log/config",
		"/dns/hosts",
		"/policy",
		"/system/version",
		"/system/status",
		"/observatory/status",
		"/inbounds",
		"/inbounds/forward",
		"/inbounds/reverse-users/users",
		"/inbounds/reverse-users/users/count",
		"/outbounds",
		"/outbounds/direct",
		"/router/default-outbound",
		"/router/rules",
		"/router/balancers",
		"/stats/traffic",
		"/stats/counters",
		"/stats/online",
		"/stats/online/alice@example.test",
	} {
		call(http.MethodHead, path, "", http.StatusOK)
	}
	for _, path := range []string{"/ws/logs", "/ws/routing", "/ws/traffic"} {
		call(http.MethodHead, path, "", http.StatusBadRequest)
	}
	if counter.Value() != 42 || online.Count() != 1 {
		t.Fatal("HEAD changed statistics")
	}
	jsonContains(t, call("GET", "/stats/online?includeTraffic=true", "", 200), `"uplink":42`)
	jsonContains(t, call("GET", "/stats/online/alice@example.test?includeTraffic=true", "", 200), `"uplink":42`)
	data := call("POST", "/stats/online/reset", "", 200)
	jsonContains(t, data, `"uplink":42`)
	jsonContains(t, data, `"ip":"198.51.100.25"`)
	if counter.Value() != 0 || online.Count() != 1 {
		t.Fatal("reset changed the wrong state")
	}

	origin := http.Header{"Origin": {"https://api-panel.example"}}
	req, err := http.NewRequest("OPTIONS", "http://"+address+"/v1/log/config", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = origin.Clone()
	req.Header.Set("Access-Control-Request-Method", "PUT")
	req.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || !strings.Contains(resp.Header.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("preflight rejected: %v", resp)
	}
	stream := func(path string) *websocket.Conn {
		t.Helper()
		conn, _, err := websocket.DefaultDialer.Dial("ws://"+address+"/v1/ws/"+path, origin)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		return conn
	}
	counter.Add(14)
	traffic := stream("traffic?token=" + url.QueryEscape(apiToken) + "&intervalMs=15&scope=user")
	_, data, err = traffic.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	jsonContains(t, data, `"uplinkTotal":14`)
	jsonContains(t, data, `"uplinkRate":`)
	traceLog := stream("logs?token=" + url.QueryEscape(apiToken) + "&level=error")
	call("PUT", "/log/config", `{"loglevel":"warning","dnsLog":true,"maskAddress":"full"}`, 200)
	jsonContains(t, call("GET", "/log/config", "", 200), `"maskAddress":"full"`)
	call("PUT", "/log/config", `{"maskAddress":"/9"}`, 400)
	if err := traceLog.WriteJSON(map[string]string{"level": "debug"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				xerrors.LogDebug(ctx, "stage-one trace at 198.51.100.25")
			}
		}
	}()
	for {
		_, data, err = traceLog.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("stage-one trace")) {
			break
		}
	}
	cancel()
	jsonContains(t, data, `"level":"debug"`)
	if bytes.Contains(data, []byte("198.51.100.25")) {
		t.Fatalf("unmasked address in %s", data)
	}
}

func TestAPIDNSClearsPopulatedCache(t *testing.T) {
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	resolver := &dnswire.Server{PacketConn: packet, Handler: dnswire.HandlerFunc(func(w dnswire.ResponseWriter, req *dnswire.Msg) {
		id := queries.Add(1)
		answer := new(dnswire.Msg)
		answer.SetReply(req)
		resource, err := dnswire.NewRR(fmt.Sprintf("%s 300 IN A 192.0.2.%d", req.Question[0].Name, id))
		if err == nil {
			answer.Answer = []dnswire.RR{resource}
		}
		_ = w.WriteMsg(answer)
	})}
	ready := make(chan struct{})
	resolver.NotifyStartedFunc = func() { close(ready) }
	serveErr := make(chan error, 1)
	go func() { serveErr <- resolver.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-serveErr:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		packet.Close()
		t.Fatal("DNS fixture did not start")
	}
	t.Cleanup(func() { _ = resolver.Shutdown() })

	address := fmt.Sprintf("127.0.0.1:%d", apiPort(t))
	startAPIConfig(t, fmt.Sprintf(`{
  "api":{"listen":%q},
  "dns":{"servers":[%q],"hosts":{"route.test":"192.0.2.1"}},
  "outbounds":[{"tag":"direct","protocol":"freedom"}],
  "routing":{"domainStrategy":"IPOnDemand","rules":[{"ruleTag":"ip","ip":["192.0.2.1"],"outboundTag":"direct"}]}
 }`, address, "udp+local://"+packet.LocalAddr().String()))
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	call := func(path, body string, status int) []byte {
		t.Helper()
		return apiRequest(t, client, "http://"+address, "", "POST", "/v1"+path, body, status)
	}
	call("/router/test", `{"target":"cache.test:80","resolveDns":false}`, 404)
	if queries.Load() != 0 {
		t.Fatal("resolveDns=false performed a lookup")
	}
	request := `{"domain":"cache.test","ipv4":true,"ipv6":false}`
	for range 2 {
		jsonContains(t, call("/dns/query", request, 200), `"ips":["192.0.2.1"]`)
	}
	if queries.Load() != 1 {
		t.Fatalf("DNS lookup failed to use cache: %d queries", queries.Load())
	}
	call("/dns/cache/clear", "", 200)
	jsonContains(t, call("/dns/query", request, 200), `"ips":["192.0.2.2"]`)
	jsonContains(t, call("/router/test", `{"target":"route.test:80"}`, 200), `"resolvedIps":["192.0.2.1"]`)
}
