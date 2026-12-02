package api

import (
	"strings"
	"testing"
)

func TestAPIStageOneCommands(t *testing.T) {
	for _, tc := range []struct {
		command, method, path, body string
		watch                       bool
	}{
		{"gc", "POST", "/system/gc", "", false},
		{"geodata reload", "POST", "/geodata/reload", "", false},
		{"outbounds default", "GET", "/router/default-outbound", "", false},
		{"router default direct", "PUT", "/router/default-outbound", `{"tag":"direct"}`, false},
		{"balancers put a/b {}", "PUT", "/router/balancers/a%2Fb", `{}`, false},
		{"balancers rm edge", "DELETE", "/router/balancers/edge", "", false},
		{"observatory probe first second", "POST", "/observatory/probe", `{"tags":["first","second"]}`, false},
		{"dns query example.org", "POST", "/dns/query", `{"domain":"example.org"}`, false},
		{"dns clear", "POST", "/dns/cache/clear", "", false},
		{"dns hosts", "GET", "/dns/hosts", "", false},
		{"dns hosts {}", "PUT", "/dns/hosts", `{}`, false},
		{"log config", "GET", "/log/config", "", false},
		{"log config {}", "PUT", "/log/config", `{}`, false},
		{"log level debug", "PUT", "/log/config", `{"loglevel":"debug"}`, false},
		{"log -f --level debug", "GET", "/ws/logs?level=debug", "", true},
		{"stats traffic -f --interval-ms 50 --scope user", "GET", "/ws/traffic?intervalMs=50&scope=user", "", true},
		{"stats online --include-traffic", "GET", "/stats/online?includeTraffic=true", "", false},
		{"stats reset-online", "POST", "/stats/online/reset", "", false},
		{"policy get", "GET", "/policy", "", false},
		{"policy set-level 7 {}", "PUT", "/policy/levels/7", `{}`, false},
		{"policy rm-level 7", "DELETE", "/policy/levels/7", "", false},
		{"policy set-system {}", "PUT", "/policy/system", `{}`, false},
	} {
		t.Run(tc.command, func(t *testing.T) {
			opts, args, err := parseOptions(strings.Fields(tc.command))
			if err != nil {
				t.Fatal(err)
			}
			got, err := buildRequest(args, opts.query, strings.NewReader(""))
			if err != nil {
				t.Fatal(err)
			}
			if got.method != tc.method || got.path != "/v1"+tc.path || string(got.body) != tc.body || got.watch != tc.watch {
				t.Fatalf("unexpected request: %+v, body %s", got, got.body)
			}
		})
	}
}
