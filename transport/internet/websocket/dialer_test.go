package websocket

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// handshakeDialer records the TCP deadline and fails the first read without closing the socket.
type handshakeDialer struct {
	internet.SystemDialer
	net.Conn
	deadline time.Time
	closed   atomic.Bool
}

func (d *handshakeDialer) Dial(ctx context.Context, _ net.Address, _ net.Destination, _ *internet.SocketConfig) (net.Conn, error) {
	d.deadline, _ = ctx.Deadline()
	return d, nil
}

func (d *handshakeDialer) SetDeadline(time.Time) error { return nil }
func (d *handshakeDialer) Write(p []byte) (int, error) { return len(p), nil }
func (d *handshakeDialer) Read([]byte) (int, error)    { return 0, io.ErrUnexpectedEOF }
func (d *handshakeDialer) Close() error {
	d.closed.Store(true)
	return nil
}

func TestHandshakeDeadlineAndCleanup(t *testing.T) {
	ctx := context.Background()
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	for _, tc := range []struct {
		name        string
		ctx         context.Context
		fingerprint string
	}{
		{"ws", ctx, ""},
		{"wss", ctx, "unsafe"},
		{"utls", ctx, "chrome"},
		{"shorter caller deadline", short, "chrome"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := new(handshakeDialer)
			internet.UseAlternativeSystemDialer(d)
			defer internet.UseAlternativeSystemDialer(nil)

			settings := &internet.MemoryStreamConfig{ProtocolSettings: &Config{Path: "/"}}
			if tc.fingerprint != "" {
				settings.SecuritySettings = &tls.Config{ServerName: "localhost", Fingerprint: tc.fingerprint}
			}
			start := time.Now()
			if _, err := dialWebSocket(tc.ctx, net.TCPDestination(net.LocalHostIP, 443), settings, nil); err == nil {
				t.Fatal("expected handshake failure")
			}
			if deadline, ok := tc.ctx.Deadline(); ok {
				if !d.deadline.Equal(deadline) {
					t.Errorf("dial deadline = %v, want caller deadline %v", d.deadline, deadline)
				}
			} else if d.deadline.Before(start.Add(8*time.Second)) || d.deadline.After(time.Now().Add(8*time.Second)) {
				t.Errorf("dial deadline = %v, want the 8s handshake timeout", d.deadline)
			}
			if !d.closed.Load() {
				t.Error("failed handshake left the connection open")
			}
		})
	}
}
