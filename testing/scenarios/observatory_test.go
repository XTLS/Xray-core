package scenarios

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/commander"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/observatory/burst"
	obscommand "github.com/xtls/xray-core/app/observatory/command"
	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/app/router"
	routercommand "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestProbeHotAddedOutbound(t *testing.T) {
	for _, mode := range []string{"serial", "concurrent", "burst"} {
		t.Run(mode, func(t *testing.T) {
			ready := make(chan struct{})
			markReady := sync.OnceFunc(func() { close(ready) })
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				markReady()
				w.WriteHeader(http.StatusNoContent)
			}))
			defer target.Close()

			selector := []string{"proxy-"}
			observer := serial.ToTypedMessage(&observatory.Config{
				SubjectSelector: selector, ProbeUrl: target.URL, ProbeInterval: int64(time.Hour), EnableConcurrency: mode == "concurrent",
			})
			if mode == "burst" {
				observer = serial.ToTypedMessage(&burst.Config{SubjectSelector: selector, PingConfig: &burst.HealthPingConfig{
					Destination: target.URL, Interval: int64(time.Hour), SamplingCount: 1, HttpMethod: "HEAD",
				}})
			}
			outbound := func(tag string) *core.OutboundHandlerConfig {
				return &core.OutboundHandlerConfig{Tag: tag, ProxySettings: serial.ToTypedMessage(&freedom.Config{
					Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
				})}
			}
			addr := fmt.Sprintf("127.0.0.1:%d", pickPort(t))
			server, err := InitializeServerConfig(&core.Config{
				App: []*serial.TypedMessage{
					observer,
					serial.ToTypedMessage(&commander.Config{Tag: "api", Listen: addr, Service: []*serial.TypedMessage{
						serial.ToTypedMessage(&command.Config{}),
						serial.ToTypedMessage(&obscommand.Config{}),
						serial.ToTypedMessage(&routercommand.Config{}),
					}}),
					serial.ToTypedMessage(&router.Config{BalancingRule: []*router.BalancingRule{{
						Tag: "auto", OutboundSelector: []string{"proxy-c"}, Strategy: "leastPing",
					}}}),
				},
				Outbound: []*core.OutboundHandlerConfig{outbound("direct"), outbound("proxy-initial")},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer CloseServer(server)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			// The scheduler must already have selected the initial group before the hot add.
			select {
			case <-ready:
			case <-ctx.Done():
				t.Fatal("initial probe did not run")
			}
			conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, err = command.NewHandlerServiceClient(conn).AddOutbound(ctx, &command.AddOutboundRequest{Outbound: outbound("proxy-c")})
			if err != nil {
				t.Fatal(err)
			}
			selected := func() bool {
				info, err := routercommand.NewRoutingServiceClient(conn).GetBalancerInfo(ctx, &routercommand.GetBalancerInfoRequest{Tag: "auto"})
				if err != nil {
					t.Fatal(err)
				}
				return slices.Contains(info.GetBalancer().GetPrincipleTarget().GetTag(), "proxy-c")
			}
			if selected() {
				t.Fatal("unprobed outbound was selected")
			}
			cmd := exec.CommandContext(ctx, testBinaryPath, "api", "probeobs", "--server="+addr, "proxy-c", "proxy-c", "direct", "missing")
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("probeobs: %v: %s", err, output)
			}
			if !selected() {
				t.Fatal("leastPing did not select proxy-c on return from probeobs")
			}
			resp, err := obscommand.NewObservatoryServiceClient(conn).GetOutboundStatus(ctx, &obscommand.GetOutboundStatusRequest{})
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range resp.GetStatus().GetStatus() {
				if s.OutboundTag != "proxy-c" && s.OutboundTag != "proxy-initial" {
					t.Fatalf("unexpected probe of %q", s.OutboundTag)
				}
			}
		})
	}
}
