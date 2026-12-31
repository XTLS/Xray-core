package policy_test

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	. "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common"
)

func TestPolicy(t *testing.T) {
	manager, err := New(context.Background(), &Config{
		Level: map[uint32]*Policy{
			0: {
				Timeout: &Policy_Timeout{
					Handshake: &Second{
						Value: 2,
					},
				},
			},
		},
	})
	common.Must(err)

	pDefault := policy.SessionDefault()

	{
		p := manager.ForLevel(0)
		if p.Timeouts.Handshake != 2*time.Second {
			t.Error("expect 2 sec timeout, but got ", p.Timeouts.Handshake)
		}
		if p.Timeouts.ConnectionIdle != pDefault.Timeouts.ConnectionIdle {
			t.Error("expect ", pDefault.Timeouts.ConnectionIdle, " sec timeout, but got ", p.Timeouts.ConnectionIdle)
		}
	}

	{
		p := manager.ForLevel(1)
		if p.Timeouts.Handshake != pDefault.Timeouts.Handshake {
			t.Error("expect ", pDefault.Timeouts.Handshake, " sec timeout, but got ", p.Timeouts.Handshake)
		}
	}
}

func TestAbsentAndEmptyPolicyLevelOne(t *testing.T) {
	absent := new(Instance)
	explicit, err := New(context.Background(), &Config{})
	if err != nil {
		t.Fatal(err)
	}
	if got := absent.ForLevel(1).Timeouts.ConnectionIdle; got != 600*time.Second {
		t.Errorf("absent policy idle timeout = %v, want 600s", got)
	}
	if got, want := explicit.ForLevel(1).Timeouts.ConnectionIdle, SessionDefault().Timeouts.ConnectionIdle; got != want {
		t.Errorf("explicit empty policy idle timeout = %v, want %v", got, want)
	}
}
