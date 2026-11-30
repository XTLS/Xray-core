package browser_dialer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestDialWSContextCancelsPendingBrowserTask(t *testing.T) {
	queue := make(chan *websocket.Conn, 1)
	previous := conns
	conns = queue
	t.Cleanup(func() { conns = previous })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err == nil {
			queue <- conn
		}
	}))
	t.Cleanup(server.Close)
	browser, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws://"+server.Listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { browser.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		conn, err := DialWSContext(ctx, "ws://example.test/", nil)
		if conn != nil {
			conn.Close()
		}
		done <- err
	}()
	browser.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := browser.ReadMessage(); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("browser dial error = %v, want context canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("browser dial did not wake on cancellation")
	}
	if _, _, err := browser.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseAbnormalClosure) {
		t.Fatalf("browser read error = %v, want the pending socket closed", err)
	}
}
