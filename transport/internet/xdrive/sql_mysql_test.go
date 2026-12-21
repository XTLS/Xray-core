package xdrive

import (
	"bytes"
	"os"
	"sync"
	"testing"
)

func TestMySQLConfig(t *testing.T) {
	c := &Config{Service: "sql", RemoteFolder: "test", Secrets: []string{"user", "p?@:/#"}, Sql: &SQLConfig{Driver: "mysql", Endpoint: "localhost", Name: "test"}}
	store, err := newSQLStorage(c)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if n := sqlOptions(c); !n.GetTls() || !n.GetAutoCreateTable() {
		t.Fatal("unsafe defaults")
	}
	key := shareKey(nil, c)
	c.Sql.Endpoint = "localhost:3306"
	if shareKey(nil, c) != key {
		t.Fatal("explicit default port changed the pool key")
	}
	c.Sql.Tls = new(false)
	c.Sql.AutoCreateTable = new(false)
	if n := sqlOptions(c); n.GetTls() || n.GetAutoCreateTable() || shareKey(nil, c) == key {
		t.Fatal("explicit overrides ignored")
	}
	for host, want := range map[string]string{"localhost": "localhost:3306", "::1": "[::1]:3306", "[::1]:3333": "[::1]:3333", "127.0.0.1:3307": "127.0.0.1:3307"} {
		if got, err := mysqlAddress(host); err != nil || got != want {
			t.Errorf("%q: %q, %v", host, got, err)
		}
	}
	for _, host := range []string{"", ":3306", "host:0", "host:65536", "host?tls=false", "tcp://host"} {
		if _, err := mysqlAddress(host); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
	c.Secrets = c.Secrets[:1]
	if ValidateSQLConfig(c) == nil {
		t.Fatal("accepted missing password")
	}
}

func testMySQL(t testing.TB) *sqlStorage {
	t.Helper()
	endpoint := os.Getenv("XRAY_XDRIVE_MYSQL_ENDPOINT")
	if endpoint == "" {
		t.Skip("set XRAY_XDRIVE_MYSQL_ENDPOINT to use an isolated test schema")
	}
	m := &SQLConfig{Driver: "mysql", Endpoint: endpoint, Name: os.Getenv("XRAY_XDRIVE_MYSQL_DATABASE")}
	store, err := newSQLStorage(&Config{Service: "sql", RemoteFolder: newSessionID(), Secrets: []string{os.Getenv("XRAY_XDRIVE_MYSQL_USER"), os.Getenv("XRAY_XDRIVE_MYSQL_PASSWORD")}, Sql: m})
	if err != nil {
		t.Fatal(err)
	}
	s := store.(*sqlStorage)
	if _, err := s.List(t.Context(), sessionsDir); err != nil {
		s.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := s.db.Exec("DELETE FROM xdrive_objects WHERE folder=?", s.folder); err != nil {
			t.Error(err)
		}
		s.Close()
	})
	return s
}

func TestMySQLPrefetch(t *testing.T) {
	s := testMySQL(t).session().(*sqlStorage)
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

func TestMySQLConcurrentDelete(t *testing.T) {
	s := testMySQL(t).session().(*sqlStorage)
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

func TestMySQLSession(t *testing.T) {
	s := testMySQL(t)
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
