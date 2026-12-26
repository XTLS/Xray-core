package inbound

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type lifecycleWorker struct {
	start func() error
	close func() error
}

func (w lifecycleWorker) Start() error { return w.start() }
func (w lifecycleWorker) Close() error { return w.close() }

type lifecycleListener struct {
	internet.Listener
	closed chan struct{}
}

func (l *lifecycleListener) Close() error {
	close(l.closed)
	return nil
}

func TestWorkerStartFailureRollsBackWithoutDeadlock(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	want := errors.New("worker startup failed")
	var closed []int
	h := &AlwaysOnInboundHandler{Ctx: ctx, cancel: cancel}
	h.workers = []worker{
		lifecycleWorker{
			start: func() error { return nil },
			close: func() error { closed = append(closed, 1); return nil },
		},
		lifecycleWorker{
			start: func() error { return want },
			close: func() error { closed = append(closed, 2); return nil },
		},
	}
	h.closeOnce = sync.OnceValue(h.closeResources)
	done := make(chan error, 1)
	go func() { done <- h.Start() }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), want.Error()) {
			t.Fatalf("Start() = %v, want %v", err, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start deadlocked during rollback")
	}
	if len(closed) != 2 || closed[0] != 2 || closed[1] != 1 {
		t.Fatalf("close order = %v, want [2 1]", closed)
	}
	if ctx.Err() == nil {
		t.Fatal("rollback did not cancel the handler")
	}
}

func TestListenerCancellationOrder(t *testing.T) {
	for _, mode := range []internet.SocketConfig_TProxyMode{internet.SocketConfig_Off, internet.SocketConfig_EBPF} {
		t.Run(mode.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h := &AlwaysOnInboundHandler{
				Ctx: ctx, cancel: cancel,
				StreamSettings: &internet.MemoryStreamConfig{
					SocketSettings: &internet.SocketConfig{Tproxy: mode},
				},
			}
			listener := &lifecycleListener{closed: make(chan struct{})}
			var listenerCtx context.Context
			w := &inboundWorker{
				handler: h,
				gateway: net.TCPDestination(net.LocalHostIP, 12345),
				listenFunc: func(ctx context.Context, _ net.Address, _ net.Port, _ *internet.MemoryStreamConfig, _ internet.ConnHandler) (internet.Listener, error) {
					listenerCtx = ctx
					return listener, nil
				},
			}
			if err := w.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = w.Close() })
			h.workers = []worker{w, lifecycleWorker{
				start: func() error { return nil },
				close: func() error {
					if mode == internet.SocketConfig_EBPF && listenerCtx.Err() != nil {
						t.Error("listener cancelled before eBPF detachment")
					}
					return nil
				},
			}}
			h.closeOnce = sync.OnceValue(h.closeResources)
			cancel()
			if mode == internet.SocketConfig_Off && listenerCtx.Err() == nil {
				t.Fatal("ordinary listener did not inherit handler cancellation")
			}
			if err := h.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-listener.closed:
			default:
				t.Fatal("handler Close did not close the listener")
			}
		})
	}
}
