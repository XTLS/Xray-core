package dbwire

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBulk(t *testing.T) {
	for _, tc := range []struct {
		reply            string
		missing, invalid bool
	}{
		{"$-1\r\n", true, false},
		{"$0\r\n\r\n", false, false},
		{"$17\r\n", false, true},
		{"$2\r\nab!!", false, true},
		{"$-2\r\n", false, true},
	} {
		p := redisConn{r: bufio.NewReader(strings.NewReader(tc.reply))}
		data, err := p.bulk(16)
		if (err != nil) != tc.invalid || err == nil && (data == nil) != tc.missing {
			t.Errorf("%q: data %q, error %v", tc.reply, data, err)
		}
	}
}

func TestCloseDuringAuth(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	c := NewRedis(func(context.Context) (net.Conn, error) { return client, nil }, []string{"pass"}, 0)
	done := make(chan error, 1)
	go func() { done <- c.Exec(t.Context(), "DEL", "key") }()
	const auth = "*2\r\n$4\r\nAUTH\r\n$4\r\npass\r\n"
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, len(auth))
	if _, err := io.ReadFull(server, b); err != nil || string(b) != auth {
		t.Fatalf("AUTH: %q, %v", b, err)
	}
	go c.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("command succeeded without an AUTH reply")
		}
	case <-time.After(time.Second):
		t.Fatal("close did not interrupt AUTH")
	}
}
