package router_test

import (
	"context"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/testing/mocks"
	"google.golang.org/protobuf/proto"
)

type balancerObserver struct {
	result observatory.ObservationResult
}

func (o *balancerObserver) GetObservation(context.Context) (proto.Message, error) {
	return &o.result, nil
}

func TestBalancerFallbackAfterSampleExpiry(t *testing.T) {
	for _, strategy := range []string{"roundRobin", "random"} {
		t.Run(strategy, func(t *testing.T) {
			manager := mocks.NewOutboundManager(gomock.NewController(t))
			manager.EXPECT().Select([]string{"primary"}).Return([]string{"primary"}).AnyTimes()
			observer := new(balancerObserver)
			rule := &router.BalancingRule{
				OutboundSelector: []string{"primary"},
				Strategy:         strategy,
				FallbackTag:      "fallback",
			}
			balancer, err := rule.Build(t.Context(), manager, observer)
			if err != nil {
				t.Fatal(err)
			}

			check := func(state, want string) {
				t.Helper()
				got, err := balancer.PickOutbound()
				if err != nil {
					t.Fatalf("%s: %v", state, err)
				}
				if got != want {
					t.Errorf("%s: got %q, want %q", state, got, want)
				}
			}

			check("unobserved", "primary")
			for _, tc := range []struct {
				state string
				alive bool
				ping  *observatory.HealthPingMeasurementResult
				want  string
			}{
				{"success", true, &observatory.HealthPingMeasurementResult{All: 1}, "primary"},
				{"expired", false, &observatory.HealthPingMeasurementResult{}, "primary"},
				{"all failed", false, &observatory.HealthPingMeasurementResult{All: 2, Fail: 2}, "fallback"},
				{"recovered", true, &observatory.HealthPingMeasurementResult{All: 3, Fail: 2}, "primary"},
				{"plain failure", false, nil, "fallback"},
			} {
				observer.result.Status = []*observatory.OutboundStatus{{
					OutboundTag: "primary",
					Alive:       tc.alive,
					HealthPing:  tc.ping,
				}}
				check(tc.state, tc.want)
			}
		})
	}
}
