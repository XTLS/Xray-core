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
