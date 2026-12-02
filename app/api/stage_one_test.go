package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
	applog "github.com/xtls/xray-core/app/log"
	apppolicy "github.com/xtls/xray-core/app/policy"
	statsapp "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/features/stats"
)

func TestAPIWebSocketOrigin(t *testing.T) {
	for _, token := range []string{"", "secret"} {
		_, h := testAPI(t, token, &statsapp.Config{})
		server := httptest.NewServer(h)
		t.Cleanup(server.Close)
		path := "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/ws/traffic"
		headers := http.Header{"Origin": {"https://remote.example"}}
		if token != "" {
			path += "?token=" + token
		}
		conn, resp, err := websocket.DefaultDialer.Dial(path, headers)
		if token == "" {
			if err == nil {
				conn.Close()
				t.Fatal("cross-origin unauthenticated WebSocket accepted")
			}
			if resp == nil || resp.StatusCode != 403 {
				t.Fatalf("unexpected handshake result: %v, %v", resp, err)
			}
			resp.Body.Close()
		} else if err != nil {
			t.Fatal(err)
		} else {
			conn.Close()
		}
	}
}

func TestAPIStageOnePolicyAndLog(t *testing.T) {
	_, h := testAPI(t, "", &apppolicy.Config{}, &applog.Config{})
	call(t, h, "PUT", "/v1/policy/levels/1073741824", `{"connIdle":31}`, "", 200)
	call(t, h, "PUT", "/v1/policy/levels/4294967296", `{}`, "", 400)
	call(t, h, "PUT", "/v1/policy/system", `{"statsInboundUplink":true}`, "", 200)
	data := call(t, h, "GET", "/v1/policy", "", "", 200)
	if !strings.Contains(string(data), `"connIdle":31`) || !strings.Contains(string(data), `"statsInboundUplink":true`) {
		t.Fatalf("unexpected policy: %s", data)
	}
	call(t, h, "DELETE", "/v1/policy/levels/1073741824", "", "", 200)
	call(t, h, "PUT", "/v1/log/config", `{"loglevel":"debug","dnsLog":true,"maskAddress":"half"}`, "", 200)
	call(t, h, "PUT", "/v1/log/config", `{"loglevel":"error","maskAddress":"/7"}`, "", 400)
	data = call(t, h, "GET", "/v1/log/config", "", "", 200)
	if !strings.Contains(string(data), `"loglevel":"debug"`) || !strings.Contains(string(data), `"dnsLog":true`) || !strings.Contains(string(data), `"maskAddress":"half"`) {
		t.Fatalf("update was not atomic: %s", data)
	}
}

func TestAPIOnlineResetOnlyActive(t *testing.T) {
	server, h := testAPI(t, "", &statsapp.Config{})
	manager := server.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	for _, email := range []string{"active", "offline"} {
		online, err := manager.RegisterOnlineMap("user>>>" + email + ">>>online")
		if err != nil {
			t.Fatal(err)
		}
		if email == "active" {
			online.AddIP("192.0.2.1")
		}
		counter, err := manager.RegisterCounter("user>>>" + email + ">>>traffic>>>uplink")
		if err != nil {
			t.Fatal(err)
		}
		counter.Add(12)
	}
	data := call(t, h, "POST", "/v1/stats/online/reset", "", "", 200)
	if strings.Contains(string(data), "offline") || !strings.Contains(string(data), `"uplink":12`) {
		t.Fatalf("unexpected reset: %s", data)
	}
	if manager.GetCounter("user>>>offline>>>traffic>>>uplink").Value() != 12 {
		t.Fatal("offline traffic was reset")
	}
	if manager.GetCounter("user>>>active>>>traffic>>>uplink").Value() != 0 {
		t.Fatal("online traffic was not reset")
	}
}
