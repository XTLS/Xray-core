package grpc

import (
	"errors"
	"net"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/grpc"
)

func TestCloseBeforeServeReleasesPort(t *testing.T) {
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &Listener{s: grpc.NewServer(), listener: internet.NewOnceCloseListener(socket)}
	t.Cleanup(func() { _ = l.listener.Close() })
	addr := l.Addr().String()

	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("port still bound after Close: %v", err)
	}
	defer replacement.Close()

	if err := l.s.Serve(l.listener); !errors.Is(err, grpc.ErrServerStopped) {
		t.Fatalf("Serve() after Close = %v, want %v", err, grpc.ErrServerStopped)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
