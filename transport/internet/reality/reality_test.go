package reality

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	goreality "github.com/xtls/reality"
)

type readSignalingConn struct {
	net.Conn
	started chan struct{}
}

func (c *readSignalingConn) Read(p []byte) (int, error) {
	close(c.started)
	return c.Conn.Read(p)
}

func TestServerHandshakeCancellation(t *testing.T) {
	for _, stage := range []string{"dialing", "waiting for handshake data"} {
		t.Run(stage, func(t *testing.T) {
			waitCtx, stopWaiting := context.WithTimeout(t.Context(), 5*time.Second)
			defer stopWaiting()
			ctx, cancel := context.WithCancel(waitCtx)
			defer cancel()

			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			var dialer net.Dialer
			client, err := dialer.DialContext(waitCtx, "tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			inbound, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer inbound.Close()

			started := make(chan struct{})
			config := &goreality.Config{}
			if stage == "dialing" {
				config.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(started)
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-waitCtx.Done():
						return nil, waitCtx.Err()
					}
				}
			} else {
				target, peer := net.Pipe()
				defer target.Close()
				defer peer.Close()
				config.DialContext = func(context.Context, string, string) (net.Conn, error) {
					return &readSignalingConn{Conn: target, started: started}, nil
				}
			}

			result := make(chan error, 1)
			go func() {
				_, err := Server(ctx, inbound, config)
				result <- err
			}()
			select {
			case <-started:
			case <-waitCtx.Done():
				t.Fatal("handshake did not reach " + stage)
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Server returned %v, want context.Canceled", err)
				}
			case <-waitCtx.Done():
				t.Fatal("Server stayed blocked after cancellation")
			}
		})
	}
}

func TestListenerHandshakeCancellation(t *testing.T) {
	waitCtx, stopWaiting := context.WithTimeout(t.Context(), 5*time.Second)
	defer stopWaiting()
	ctx, cancel := context.WithCancel(waitCtx)
	defer cancel()

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target, peer := net.Pipe()
	defer target.Close()
	defer peer.Close()
	started := make(chan struct{})
	l := NewListener(ctx, inner, &goreality.Config{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &readSignalingConn{Conn: target, started: started}, nil
		},
	})
	defer l.Close()
	acceptResult := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if conn != nil {
			conn.Close()
		}
		acceptResult <- err
	}()

	var dialer net.Dialer
	client, err := dialer.DialContext(waitCtx, "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline, _ := waitCtx.Deadline()
	if err := client.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	select {
	case <-started:
	case <-waitCtx.Done():
		t.Fatal("handshake did not reach the blocked target read")
	}
	cancel()

	var data [1]byte
	if _, err := client.Read(data[:]); !errors.Is(err, io.EOF) {
		t.Errorf("client read after listener cancellation: %v, want EOF", err)
	}
	if _, err := peer.Read(data[:]); !errors.Is(err, io.EOF) {
		t.Errorf("target peer read after listener cancellation: %v, want EOF", err)
	}
	select {
	case err := <-acceptResult:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Accept after listener cancellation: %v, want context.Canceled", err)
		}
	case <-waitCtx.Done():
		t.Error("Accept stayed blocked after listener cancellation")
	}
}
