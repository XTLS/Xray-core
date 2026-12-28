package kcp

import (
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

type noOpCloser struct{}

func (noOpCloser) Close() error { return nil }

// A packet that arrives after flush read the clock must not count as 49 days of silence.
func TestFlushWithNewerIncomingTime(t *testing.T) {
	conn := NewConnection(ConnMetadata{Conversation: 1}, buf.DiscardBytes, noOpCloser{}, NewConfig().(*Config))
	defer conn.Terminate()

	atomic.StoreUint32(&conn.lastIncomingTime, conn.Elapsed()+1000)
	conn.flush()
	if state := conn.State(); state != StateActive {
		t.Error("unexpected state: ", state)
	}
}
