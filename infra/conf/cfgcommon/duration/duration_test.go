package duration_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/xtls/xray-core/infra/conf/cfgcommon/duration"
)

type testWithDuration struct {
	Duration duration.Duration
}

func TestDurationMarshalling(t *testing.T) {
	exp := "\"5s\""
	dr := duration.Duration(5000000000)
	if b, err := dr.MarshalJSON(); err != nil {
		t.Error(err)
	} else if exp != string(b) {
		t.Errorf("expected: %s, actual: %s", exp, string(b))
	}
}

func TestDurationUnmarshalling(t *testing.T) {
	js := "5000000000"
	exp := duration.Duration(5000000000)
	var dr duration.Duration
	if err := dr.UnmarshalJSON([]byte(js)); err != nil {
		t.Error(err)
		return
	}
	if exp != dr {
		t.Errorf("expected: %v, actual: %v", exp, dr)
	}
}

func TestDurationJSON(t *testing.T) {
	expected := &testWithDuration{
		Duration: duration.Duration(time.Hour),
	}
	data, err := json.Marshal(expected)
	if err != nil {
		t.Error(err)
		return
	}
	actual := &testWithDuration{}
	err = json.Unmarshal(data, &actual)
	if err != nil {
		t.Error(err)
		return
	}
	if actual.Duration != expected.Duration {
		t.Errorf("expected: %s, actual: %s", time.Duration(expected.Duration), time.Duration(actual.Duration))
	}
}
