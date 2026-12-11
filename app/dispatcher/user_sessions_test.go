package dispatcher

import (
	"errors"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/usersession"
)

func TestUserSessionReplayBeforeStart(t *testing.T) {
	d := new(DefaultDispatcher)
	defer d.Close()
	err := d.Init(&Config{UserSessionBlocks: []*UserSessionBlock{
		{Email: "blocked", UntilUnixMs: time.Now().Add(time.Minute).UnixMilli()},
		{Email: "expired", UntilUnixMs: time.Now().Add(-time.Second).UnixMilli()},
	}}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// No Start call: admission must already be protected at feature initialization.
	if _, err := d.UserSessions().Track("blocked", func() error { return nil }); !errors.Is(err, usersession.ErrUserBlocked) {
		t.Fatal("startup lease not installed", err)
	}
	cleanup, err := d.UserSessions().Track("expired", func() error { return nil })
	if err != nil {
		t.Fatal("expired lease replayed", err)
	}
	cleanup()
}

func TestUserSessionReplayRejectsInvalidLease(t *testing.T) {
	d := new(DefaultDispatcher)
	defer d.Close()
	if err := d.Init(&Config{UserSessionBlocks: []*UserSessionBlock{
		{Email: "user", UntilUnixMs: time.Now().Add(25 * time.Hour).UnixMilli()},
	}}, nil, nil, nil, nil); err == nil {
		t.Fatal("invalid active lease accepted")
	}
}
