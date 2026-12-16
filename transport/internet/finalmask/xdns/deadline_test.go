package xdns

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
)

func TestReadDeadline(t *testing.T) {
	t.Run("client", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := &xdnsClient{readCh: make(chan packet, 1), closeCh: make(chan struct{})}
			testReadDeadline(t, c, c.readCh, c.closeCh)
		})
	})
	t.Run("server", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := &xdnsServer{readCh: make(chan packet, 1), closeCh: make(chan struct{})}
			testReadDeadline(t, c, c.readCh, c.closeCh)
		})
	})
}

func testReadDeadline(t *testing.T, conn net.PacketConn, data chan packet, done chan struct{}) {
	defer close(data)
	set := func(at time.Time) {
		t.Helper()
		if err := conn.SetReadDeadline(at); err != nil {
			t.Fatal(err)
		}
	}
	read := func() <-chan error {
		result := make(chan error, 1)
		go func() {
			_, _, err := conn.ReadFrom(make([]byte, 1))
			result <- err
		}()
		synctest.Wait()
		return result
	}
	check := func(result <-chan error, want error) {
		t.Helper()
		synctest.Wait()
		select {
		case err := <-result:
			if !errors.Is(err, want) {
				t.Fatalf("ReadFrom returned %v, want %v", err, want)
			}
		default:
			t.Fatal("ReadFrom is still blocked")
		}
	}

	// QUIC sets an immediate deadline while closing its transport.
	first, second := read(), read()
	set(time.Now())
	check(first, os.ErrDeadlineExceeded)
	check(second, os.ErrDeadlineExceeded)

	// Expired reads must leave queued data for a later read.
	p := make([]byte, 1, 4096)
	p[0] = 42
	data <- packet{p: p}
	check(read(), os.ErrDeadlineExceeded)
	set(time.Time{})
	var b [1]byte
	if n, _, err := conn.ReadFrom(b[:]); n != 1 || b[0] != 42 || err != nil {
		t.Fatalf("ReadFrom after reset = %d, %v", n, err)
	}

	set(time.Now().Add(time.Second))
	pending := read()
	set(time.Now().Add(2 * time.Second))
	time.Sleep(time.Second)
	synctest.Wait()
	select {
	case err := <-pending:
		t.Fatalf("ReadFrom returned before extended deadline: %v", err)
	default:
	}
	time.Sleep(time.Second)
	check(pending, os.ErrDeadlineExceeded)

	set(time.Now().Add(time.Second))
	pending = read()
	set(time.Time{})
	time.Sleep(2 * time.Second)
	close(done)
	check(pending, io.ErrClosedPipe)
}

func TestCloseWithReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &xdnsClient{readCh: make(chan packet), closeCh: make(chan struct{})}
		if err := c.SetReadDeadline(time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		go func() {
			if _, _, err := c.ReadFrom(nil); !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("ReadFrom on close: %v", err)
			}
		}()
		synctest.Wait()
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := c.SetReadDeadline(time.Now()); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("SetReadDeadline after close: %v", err)
		}
	})
}

// Exercise the actual shutdown sequence, including QUIC's deadline reset.
// The caller owns the PacketConn and must be able to keep using it.
func TestQUICTransportClose(t *testing.T) {
	for _, side := range []string{"client", "server"} {
		t.Run(side, func(t *testing.T) {
			data := make(chan packet, 1)
			done := make(chan struct{})
			var conn net.PacketConn = &xdnsClient{readCh: data, closeCh: done}
			if side == "server" {
				raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				conn = &xdnsServer{PacketConn: raw, readCh: data, closeCh: done}
			}
			defer conn.Close()
			tr := &quic.Transport{Conn: conn}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, _, err := tr.ReadNonQUICPacket(ctx, nil); !errors.Is(err, context.Canceled) {
				t.Fatalf("initialize transport: %v", err)
			}
			closed := make(chan error, 1)
			go func() { closed <- tr.Close() }()
			select {
			case err := <-closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("QUIC transport blocked waiting for ReadFrom")
			}
			data <- packet{p: make([]byte, 1, 4096)}
			if n, _, err := conn.ReadFrom(make([]byte, 1)); n != 1 || err != nil {
				t.Fatalf("read after transport close = %d, %v", n, err)
			}
		})
	}
}
