package turn

import (
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/transport/internet"
)

func TestConcurrentRequestReplies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		a := &allocation{
			sock: &internet.FakePacketConn{Conn: client},
			txs:  make(map[[stun.TransactionIDSize]byte]chan *stun.Message),
			done: make(chan struct{}),
		}
		defer a.stop()

		var calls sync.WaitGroup
		start := func(method stun.Method) *stun.Message {
			calls.Go(func() {
				resp, err := a.call(method, time.Second)
				if err != nil {
					t.Errorf("%s: %v", method, err)
				} else if resp.Type.Method != method {
					t.Errorf("%s got a %s response", method, resp.Type.Method)
				}
			})
			req := stun.New()
			_, err := req.ReadFrom(server)
			require.NoError(t, err)
			return req
		}

		refresh := start(stun.MethodRefresh)
		permission := start(stun.MethodCreatePermission)
		// Drain retries so a lost reply times out instead of blocking a write.
		go io.Copy(io.Discard, server)
		for _, req := range []*stun.Message{permission, refresh} {
			a.handleMessage(stun.MustBuild(req, stun.NewType(req.Type.Method, stun.ClassSuccessResponse)))
		}
		calls.Wait()
	})
}
