package burst

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestBurstProbeStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := New(t.Context(), &Config{PingConfig: &HealthPingConfig{SamplingCount: 2}}, nil, nil)
		o.hp.PutResult("test", rttFailed)
		got := o.createResult()[0]
		if got.LastSeenTime != 0 || got.LastTryTime != time.Now().Unix() {
			t.Errorf("first probe failed: %v", got)
		}

		time.Sleep(time.Second)
		o.hp.PutResult("test", 12*time.Millisecond)
		seen := time.Now().Unix()
		time.Sleep(time.Second)
		o.hp.PutResult("test", rttFailed)
		tried := time.Now().Unix()

		// Reading the same samples later must not advance either clock.
		time.Sleep(time.Second)
		got = o.createResult()[0]
		if !got.Alive || got.Delay != 12 || got.LastSeenTime != seen || got.LastTryTime != tried {
			t.Errorf("mixed samples: %v", got)
		}

		// Evict the success from the RTT window, but keep its timestamp.
		o.hp.PutResult("test", rttFailed)
		tried = time.Now().Unix()
		got = o.createResult()[0]
		if got.Alive || got.Delay != 99999999 || got.LastErrorReason == "" ||
			got.LastSeenTime != seen || got.LastTryTime != tried ||
			got.HealthPing.All != 2 || got.HealthPing.Fail != 2 {
			t.Errorf("all failed: %v", got)
		}

		time.Sleep(time.Hour)
		got = o.createResult()[0]
		if got.Alive || got.HealthPing.All != 0 || got.Delay != 0 || got.LastErrorReason != "" ||
			got.LastSeenTime != seen || got.LastTryTime != tried {
			t.Errorf("expired samples: %v", got)
		}

		o.hp.PutResult("test", 7*time.Millisecond)
		got = o.createResult()[0]
		if !got.Alive || got.Delay != 7 || got.LastErrorReason != "" ||
			got.LastSeenTime != time.Now().Unix() || got.LastTryTime != got.LastSeenTime {
			t.Errorf("recovered: %v", got)
		}
	})
}
