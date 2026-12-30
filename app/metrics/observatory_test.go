package metrics

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/stats"
	"google.golang.org/protobuf/proto"
)

type testObservatory []*observatory.OutboundStatus

func (o testObservatory) GetObservation(context.Context) (proto.Message, error) {
	return &observatory.ObservationResult{Status: o}, nil
}

func TestBurstStatusReportsFalse(t *testing.T) {
	observer := testObservatory{
		{OutboundTag: "dead", HealthPing: &observatory.HealthPingMeasurementResult{All: 1, Fail: 1}},
		{OutboundTag: "empty", HealthPing: &observatory.HealthPingMeasurementResult{}},
		{OutboundTag: "plain"},
	}
	h := NewMetricsHandler(t.Context(), &Config{}, nil, &stats.Instance{}, observer)
	rec := httptest.NewRecorder()
	h.httpHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/debug/vars", nil))
	var payload struct {
		Observatory map[string]struct {
			Alive *bool `json:"alive"`
		} `json:"observatory"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if alive := payload.Observatory["dead"].Alive; alive == nil || *alive {
		t.Error("expected an explicit false for the failed burst")
	}
	if payload.Observatory["empty"].Alive != nil || payload.Observatory["plain"].Alive != nil {
		t.Error("expected unchanged JSON for empty windows and plain observations")
	}
}
