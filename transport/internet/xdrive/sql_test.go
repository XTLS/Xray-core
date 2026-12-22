package xdrive

import (
	"bytes"
	"context"
	"encoding/hex"
	stdnet "net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
	"github.com/xtls/xray-core/transport/internet/xdrive/internal/sqlwire"
)

func TestSQLConfig(t *testing.T) {
	c := &Config{Service: "sql", RemoteFolder: "test", Secrets: []string{"user", "p?@:/#"}, Sql: &SQLConfig{Endpoint: "mysql://localhost", Name: "test"}}
	store, err := newSQLStorage(nil, c)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if n := sqlOptions(c); !n.GetAutoCreateTable() {
		t.Fatal("expected automatic table creation")
	}
	if other, err := newSQLStorage(&internet.MemoryStreamConfig{SecurityType: "invalid"}, c); err == nil {
		other.Close()
		t.Fatal("unexpected plaintext fallback")
	}
	key := shareKey(nil, c)
	c.Sql.Endpoint = "mysql://localhost:3306"
	if shareKey(nil, c) != key {
		t.Fatal("explicit default port changed the pool key")
	}
	c.Sql.AutoCreateTable = new(false)
	if n := sqlOptions(c); n.GetAutoCreateTable() || shareKey(nil, c) == key {
		t.Fatal("explicit overrides ignored")
	}
	for raw, want := range map[string]string{"mysql://localhost": "localhost:3306", "postgres://[::1]": "[::1]:5432", "postgres://localhost:5433": "localhost:5433", "mysql://127.0.0.1:3307": "127.0.0.1:3307"} {
		if got, err := sqlEndpoint(raw); err != nil || got.Host != want {
			t.Errorf("%q: %v, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "mysql://:3306", "postgres://host:0", "mysql://host:65536", "postgres://host?tls=false", "tcp://host", "mysql://user:pass@host", "postgres://host/db", "mysql://host#x"} {
		if _, err := sqlEndpoint(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	c.Secrets = c.Secrets[:1]
	if ValidateSQLConfig(c) == nil {
		t.Fatal("accepted missing password")
	}
}

func TestSQLCancelLogin(t *testing.T) {
	client, server := stdnet.Pipe()
	defer server.Close()
	defer client.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	connector := sqlwire.Connector{
		User: "test", Password: "test", Database: "test",
		Dial: func(context.Context) (stdnet.Conn, error) { return client, nil },
	}
	done := make(chan error, 1)
	go func() { _, err := connector.Connect(ctx); done <- err }()
	// Sending just one header byte ensures login is blocked in a packet read.
	if err := server.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Write([]byte{10}); err != nil {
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

func testSQL(t testing.TB) *sqlStorage {
	t.Helper()
	endpoint := os.Getenv("XRAY_XDRIVE_SQL_ENDPOINT")
	if endpoint == "" {
		t.Skip("set XRAY_XDRIVE_SQL_ENDPOINT to use an isolated test schema")
	}
	m := &SQLConfig{Endpoint: endpoint, Name: os.Getenv("XRAY_XDRIVE_SQL_DATABASE")}
	secure := &tls.Config{UseSystemCa: true, ServerName: os.Getenv("XRAY_XDRIVE_SQL_SERVER_NAME")}
	if pin := os.Getenv("XRAY_XDRIVE_SQL_CERT_SHA256"); pin != "" {
		hash, err := hex.DecodeString(pin)
		if err != nil || len(hash) != 32 {
			t.Fatal("invalid test certificate SHA-256")
		}
		secure.PinnedPeerCertSha256 = [][]byte{hash}
	}
	stream := &internet.MemoryStreamConfig{SecuritySettings: secure}
	if os.Getenv("XRAY_XDRIVE_SQL_PLAINTEXT") == "1" {
		stream.SecuritySettings = nil
	}
	if addr := os.Getenv("XRAY_XDRIVE_SQL_ADDRESS"); addr != "" {
		dest, err := net.ParseDestination("tcp:" + addr)
		if err != nil {
			t.Fatal(err)
		}
		stream.Destination = &dest
	}
	store, err := newSQLStorage(stream, &Config{Service: "sql", RemoteFolder: newSessionID(), Secrets: []string{os.Getenv("XRAY_XDRIVE_SQL_USER"), os.Getenv("XRAY_XDRIVE_SQL_PASSWORD")}, Sql: m})
	if err != nil {
		t.Fatal(err)
	}
	s := store.(*sqlStorage)
	if _, err := s.List(t.Context(), sessionsDir); err != nil {
		s.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.exec(context.Background(), "DELETE FROM xdrive_objects WHERE folder=?", s.folder); err != nil {
			t.Error(err)
		}
		s.Close()
	})
	return s
}

func TestSQLPrefetch(t *testing.T) {
	s := testSQL(t).session().(*sqlStorage)
	defer s.Close()
	ctx := t.Context()
	p := downlinkPrefix(newSessionID())
	s.options = &SQLConfig{PrefetchCount: 2, PrefetchBytes: 4}
	a, b := objectName(p, 0, segSuffix), objectName(p, 1, segSuffix)
	for name, data := range map[string]string{a: "ok", b: "big"} {
		if err := s.Put(ctx, name, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.List(ctx, p); err != nil {
		t.Fatal(err)
	}
	if string(s.cache[a]) != "ok" || s.cache[b] != nil {
		t.Fatal("unexpected prefetch window")
	}
	if err := s.Put(ctx, a, []byte("x")); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{b, a} {
		data, err := s.Get(ctx, key)
		if err != nil || string(data) != map[string]string{a: "x", b: "big"}[key] {
			t.Fatalf("fallback: %q %v", data, err)
		}
	}
	if entries, err := s.List(ctx, p); err != nil || len(entries) != 2 {
		t.Fatalf("hint hid entries: %v %v", entries, err)
	}
}

func TestSQLConcurrentDelete(t *testing.T) {
	s := testSQL(t).session().(*sqlStorage)
	defer s.Close()
	ctx := t.Context()
	p := uplinkPrefix(newSessionID())
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 16 {
		name := objectName(p, int64(i), segSuffix)
		if err := s.Put(ctx, name, []byte("a")); err != nil {
			t.Fatal(err)
		}
		wg.Go(func() {
			<-start
			if err := s.Delete(ctx, name); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	if entries, err := s.List(ctx, p); err != nil || len(entries) != 0 {
		t.Fatalf("remaining: %v %v", entries, err)
	}
}

func TestSQLSession(t *testing.T) {
	s := testSQL(t)
	ctx := t.Context()
	id := newSessionID()
	first := objectName(downlinkPrefix(id), 0, segSuffix)
	other := objectName(downlinkPrefix(id+"1"), 0, segSuffix)
	child := s.session().(Storage)
	data := []byte{0, 255, 0, 39, 92}
	for _, key := range []string{first, other} {
		if err := child.Put(ctx, key, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := child.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := s.List(ctx, streamsDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected two distinct sessions, got %v: %v", entries, err)
	}
	if entries[0].Name == entries[1].Name || (entries[0].Name != id && entries[1].Name != id) {
		t.Fatalf("unexpected session names: %v", entries)
	}
	if err := s.Delete(ctx, sessionPrefix(id)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, first); err != errNotFound {
		t.Fatalf("deleted: %v", err)
	}
	if got, err := s.Get(ctx, other); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("other session: %x %v", got, err)
	}
}

func TestSQLReplaceEmpty(t *testing.T) {
	s := testSQL(t)
	key := sessionPrefix(newSessionID())
	for _, value := range [][]byte{{42}, {}, {0, 255}} {
		if err := s.Put(t.Context(), key, value); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Get(t.Context(), key); err != nil || !bytes.Equal(got, value) {
			t.Fatalf("read after upsert: %x %v", got, err)
		}
	}
}

// A full segment crosses the MySQL 24-bit packet boundary in both directions.
func TestSQLMaxSegment(t *testing.T) {
	s := testSQL(t)
	key := sessionPrefix(newSessionID())
	data := bytes.Repeat([]byte{0, 0xff, 39, 92}, maxSegmentBytes/4)
	if err := s.Put(t.Context(), key, data); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(t.Context(), key)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("full segment: got %d bytes: %v", len(got), err)
	}
}
