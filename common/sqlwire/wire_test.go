package sqlwire

import (
	"bytes"
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// A scripted peer makes protocol errors deterministic without a database.
type peer struct {
	net.Conn
	in  *bytes.Reader
	out bytes.Buffer
}

func (p *peer) Read(b []byte) (int, error)  { return p.in.Read(b) }
func (p *peer) Write(b []byte) (int, error) { return p.out.Write(b) }

func TestStartupErrors(t *testing.T) {
	for _, tc := range []struct {
		pg             bool
		response, code string
	}{
		{false, "\x03\x00\x00\x00\xff\x10\x04", "1040"},
		{true, "R\x00\x00\x00\x08\x00\x00\x00\x00E\x00\x00\x00\x0cC3D000\x00\x00", "3D000"},
	} {
		w := &wire{Conn: &peer{in: bytes.NewReader([]byte(tc.response))}}
		var p protocol = &mysql{wire: w}
		if tc.pg {
			p = &postgres{wire: w}
		}
		err := p.login(t.Context(), &Connector{User: "user", Database: "db", Password: "pwd"})
		var e *ServerError
		if !errors.As(err, &e) || e.Code != tc.code {
			t.Fatalf("want %s, got %v", tc.code, err)
		}
	}
}

func TestFrames(t *testing.T) {
	for _, data := range []string{"\x01\x00\x00\x01x", "\x02\x00\x00\x00x", "\xff\xff\xff\x00"} {
		m := mysql{wire: &wire{Conn: &peer{in: bytes.NewReader([]byte(data))}}}
		if _, err := m.mysqlRead(mysqlControl); err != errProtocol && err != io.ErrUnexpectedEOF {
			t.Fatalf("bad packet: %v", err)
		}
	}
	p := postgres{wire: &wire{Conn: &peer{in: bytes.NewReader([]byte("D\xff\xff\xff\xff"))}}}
	if _, _, err := p.pgRead(maxFrame); err != errProtocol {
		t.Fatalf("oversize frame: %v", err)
	}
}

func TestIdleReuse(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	c := &connection{raw: client, session: client, protocol: &postgres{wire: &wire{Conn: client}}}
	c.idleSince = time.Now()
	if err := c.ResetSession(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.idleSince = time.Now().Add(-time.Minute)
	go func() {
		var sync [5]byte
		io.ReadFull(server, sync[:])
		server.Close()
	}()
	if err := c.ResetSession(context.Background()); err != driver.ErrBadConn || c.IsValid() {
		t.Fatalf("stale connection: %v", err)
	}
}

func TestStatementResultMismatch(t *testing.T) {
	// No connection: both calls must fail before touching the wire.
	write := &statement{}
	if _, err := write.QueryContext(t.Context(), nil); err != unsupported {
		t.Fatalf("query on write: %v", err)
	}
	read := &statement{columns: []string{"value"}}
	if _, err := read.ExecContext(t.Context(), nil); err != unsupported {
		t.Fatalf("exec on query: %v", err)
	}
}

func TestDisconnectAfterSend(t *testing.T) {
	for _, read := range []bool{false, true} {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		// Accept the entire request, then disconnect before the first response.
		p := &peer{Conn: client, in: bytes.NewReader(nil)}
		c := &connection{raw: client, session: client, protocol: &postgres{wire: &wire{Conn: p}}}
		stmt := &statement{connection: c, id: 1}
		var err error
		if read {
			stmt.columns = []string{"value"}
			_, err = stmt.QueryContext(t.Context(), nil)
		} else {
			_, err = stmt.ExecContext(t.Context(), nil)
		}
		if p.out.Len() == 0 || c.IsValid() || err == nil || errors.Is(err, driver.ErrBadConn) != read {
			t.Fatalf("read=%v: valid=%v err=%v", read, c.IsValid(), err)
		}
	}
}

func TestCancelLogin(t *testing.T) {
	t.Run("mysql", func(t *testing.T) { testCancelLogin(t, false) })
	t.Run("postgres", func(t *testing.T) { testCancelLogin(t, true) })
}

func testCancelLogin(t *testing.T, postgres bool) {
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	connector := Connector{
		Postgres: postgres,
		User:     "test", Password: "test", Database: "test",
		Dial: func(context.Context) (net.Conn, error) { return client, nil },
	}
	done := make(chan error, 1)
	go func() { _, err := connector.Connect(ctx); done <- err }()
	// Exchange one byte to block MySQL reading its greeting or PostgreSQL writing startup.
	if err := server.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	exchange := server.Write
	if postgres {
		exchange = server.Read
	}
	if _, err := exchange([]byte{10}); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("login succeeded after cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt login")
	}
}
