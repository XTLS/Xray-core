package splithttp

import (
	"errors"
	"net"
	"net/http"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
)

func TestCloseBeforeServeReleasesPort(t *testing.T) {
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()

	listener := &Listener{listener: internet.NewOnceCloseListener(socket)}
	addr := listener.Addr().String()

	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("port still bound after Close: %v", err)
	}
	defer replacement.Close()

	if err := listener.server.Serve(listener.listener); !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("Serve() after Close = %v, want %v", err, http.ErrServerClosed)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
