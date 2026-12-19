package udpdiag

import (
	"context"
	"fmt"
	"io"
	"syscall"
	"testing"
	"time"
)

type updates int

func (u *updates) Update() { *u++ }

func TestTrace(t *testing.T) {
	tr := new(Trace)
	ctx := WithTrace(context.Background(), tr)
	if From(ctx) != tr || tr.Age() != "unseen" {
		t.Fatal("trace")
	}
	var n updates
	tr.Track(&n).Update()
	if n != 1 || tr.Age() != "lt1s" {
		t.Fatal("activity")
	}
	tr.End(fmt.Errorf("request: %w", io.ErrClosedPipe), false, true)
	tr.End(context.Canceled, true, false)
	if tr.Result() != "up_pipe" {
		t.Fatal(tr.Result())
	}
	if reason(context.Canceled, true, false) != "timer" || reason(syscall.ECONNREFUSED, false, false) != "refused" || age(time.Second) != "1to5s" || age(5*time.Second) != "5to30s" || age(30*time.Second) != "ge30s" {
		t.Fatal("classification")
	}
}
