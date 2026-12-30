package xdrive

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestDBConfig(t *testing.T) {
	c := &Config{Service: "db", Endpoint: "mysql://localhost/test/objects", Secrets: []string{"user", "p?@:/#"}}
	store, err := newDBStorage(nil, c)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if n := dbOptions(c.Db); !n.GetAutoCreateTable() {
		t.Fatal("expected automatic table creation")
	}
	if other, err := newDBStorage(&internet.MemoryStreamConfig{SecurityType: "invalid"}, c); err == nil {
		other.Close()
		t.Fatal("unexpected plaintext fallback")
	}
	key := shareKey(nil, c)
	c.Endpoint = "mysql://localhost:3306/test/objects"
	if shareKey(nil, c) != key {
		t.Fatal("explicit default port changed the pool key")
	}
	c.Db = &DBConfig{AutoCreateTable: new(false)}
	if n := dbOptions(c.Db); n.GetAutoCreateTable() || shareKey(nil, c) == key {
		t.Fatal("explicit overrides ignored")
	}
	for raw, want := range map[string]string{"mysql://localhost": "localhost:3306", "postgres://[::1]": "[::1]:5432", "postgres://localhost:5433": "localhost:5433", "mysql://127.0.0.1:3307": "127.0.0.1:3307"} {
		if got, err := dbEndpoint(raw + "/test/objects"); err != nil || got.Host != want {
			t.Errorf("%q: %v, %v", raw, got, err)
		}
	}
	for _, raw := range []string{
		"", "mysql://:3306/db/t", "postgres://host:0/db/t",
		"mysql://host:65536/db/t", "postgres://host/db/t?tls=false", "tcp://host/db/t",
		"mysql://user:pass@host/db/t", "postgres://host/db", "mysql://host/db/t#x",
		"mysql://host/db/t;drop", "postgres://host/db/a.b", "redis://host/-1",
		"redis://host/0/a/b", "redis://host/0/old",
	} {
		if _, err := dbEndpoint(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	c.Db = nil
	c.Endpoint = "mysql://localhost/test/other"
	if shareKey(nil, c) == key {
		t.Fatal("shared pool across SQL tables")
	}
	c.Secrets = c.Secrets[:1]
	if ValidateDBConfig(c) == nil {
		t.Fatal("accepted missing password")
	}
	c.Endpoint = "redis://localhost/0"
	key = shareKey(nil, c)
	c.Endpoint = "redis://localhost:6379/0"
	if shareKey(nil, c) != key {
		t.Fatal("explicit Redis port changed pool key")
	}
	c.Db = &DBConfig{Prefix: "xdrive"}
	if key == "" || shareKey(nil, c) != key {
		t.Fatal("explicit default Redis prefix changed pool key")
	}
	c.Db.Prefix = "other"
	if other := shareKey(nil, c); other == "" || other == key {
		t.Fatal("Redis prefix not isolated")
	}
	c.Db.Prefix = "{}"
	if ValidateDBConfig(c) == nil {
		t.Fatal("accepted invalid Redis prefix")
	}
	c.Db = nil
	c.Endpoint = "redis://localhost/1"
	if shareKey(nil, c) == key {
		t.Fatal("shared pool across Redis databases")
	}
}

func testDB(t testing.TB) (*dbStorage, *internet.MemoryStreamConfig) {
	t.Helper()
	endpoint := os.Getenv("XRAY_XDRIVE_DB_ENDPOINT")
	if endpoint == "" {
		t.Skip("set XRAY_XDRIVE_DB_ENDPOINT to use an isolated test schema")
	}
	endpoint += "/test_" + newSessionID()
	secure := &tls.Config{UseSystemCa: true, ServerName: os.Getenv("XRAY_XDRIVE_DB_SERVER_NAME")}
	if pin := os.Getenv("XRAY_XDRIVE_DB_CERT_SHA256"); pin != "" {
		hash, err := hex.DecodeString(pin)
		if err != nil || len(hash) != 32 {
			t.Fatal("invalid test certificate SHA-256")
		}
		secure.PinnedPeerCertSha256 = [][]byte{hash}
	}
	stream := &internet.MemoryStreamConfig{SecuritySettings: secure}
	if os.Getenv("XRAY_XDRIVE_DB_PLAINTEXT") == "1" {
		stream.SecuritySettings = nil
	}
	if addr := os.Getenv("XRAY_XDRIVE_DB_ADDRESS"); addr != "" {
		dest, err := net.ParseDestination("tcp:" + addr)
		if err != nil {
			t.Fatal(err)
		}
		stream.Destination = &dest
	}
	config := &Config{Service: "db", Endpoint: endpoint, Secrets: []string{os.Getenv("XRAY_XDRIVE_DB_USER"), os.Getenv("XRAY_XDRIVE_DB_PASSWORD")}}
	stream.ProtocolSettings = config
	store, err := newDBStorage(stream, config)
	if err != nil {
		t.Fatal(err)
	}
	s := store.(*dbStorage)
	if _, err := s.List(t.Context(), sessionsDir); err != nil {
		s.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := s.db.ExecContext(context.Background(), "DROP TABLE "+s.table); err != nil {
			t.Error(err)
		}
		s.Close()
	})
	return s, stream
}

func TestSQLTransport(t *testing.T) {
	_, settings := testDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	checkTransport(t, ctx, settings)
}

func TestDBPrefetch(t *testing.T) {
	db, _ := testDB(t)
	s := db.session().(*dbStorage)
	defer s.Close()
	ctx := t.Context()
	p := downlinkPrefix(newSessionID())
	s.options = &DBConfig{PrefetchCount: 2, PrefetchBytes: 4}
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
		t.Fatalf("List omitted entries: %v %v", entries, err)
	}
}

func TestDBConcurrentDelete(t *testing.T) {
	db, _ := testDB(t)
	s := db.session().(*dbStorage)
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

func TestDBSession(t *testing.T) {
	s, _ := testDB(t)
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

func TestDBReplaceEmpty(t *testing.T) {
	s, _ := testDB(t)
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
func TestDBMaxSegment(t *testing.T) {
	s, _ := testDB(t)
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

func TestWALCursor(t *testing.T) {
	t.Run("local", func(t *testing.T) {
		s, err := newLocalStorage(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		checkWALCursor(t, s)
	})
	t.Run("db", func(t *testing.T) {
		db, _ := testDB(t)
		s := db.session().(*dbStorage)
		defer s.Close()
		checkWALCursor(t, s)
	})
}

func checkWALCursor(t *testing.T, s Storage) {
	t.Helper()
	ctx := t.Context()
	p := downlinkPrefix(newSessionID())
	put := func(seq int64) {
		t.Helper()
		if err := s.Put(ctx, objectName(p, seq, segSuffix), []byte{byte(seq)}); err != nil {
			t.Fatal(err)
		}
	}
	put(0)
	put(2)
	r := walReader{ctx: ctx, storage: s, prefix: p, params: paramsFromConfig(&Config{}), seq: 1, ch: make(chan []byte, 3)}
	if advanced, _, err := r.poll(); err != nil || advanced || r.holeSince.IsZero() {
		t.Fatalf("missing segment not detected: %v", err)
	}
	put(1)
	if _, _, err := r.poll(); err != nil || r.seq != 3 || len(r.ch) != 2 || (<-r.ch)[0] != 1 || (<-r.ch)[0] != 2 {
		t.Fatalf("out of order delivery: %v", err)
	}
	if l, ok := s.(walLister); ok {
		if entries, err := l.listWAL(ctx, p, r.seq); err != nil || len(entries) != 0 {
			t.Fatalf("history returned: %v %v", entries, err)
		}
	}
	if err := s.Delete(ctx, objectName(p, 2, segSuffix)); err != nil {
		t.Fatal(err)
	}
	if l, ok := s.(walLister); ok {
		if entries, err := l.listWAL(ctx, p, 2); err != nil || len(entries) != 0 {
			t.Fatalf("deleted segment returned: %v %v", entries, err)
		}
	}
	put(1_000_000_000)
	r.seq = 999_999_999
	if _, _, err := r.poll(); err != nil || r.holeSince.IsZero() {
		t.Fatalf("lost hole at width change: %v", err)
	}
}

func TestRedisTransport(t *testing.T) {
	endpoint := os.Getenv("XRAY_XDRIVE_REDIS_ENDPOINT")
	if endpoint == "" {
		t.Skip("set XRAY_XDRIVE_REDIS_ENDPOINT to use a disposable Redis instance")
	}
	secrets := []string{os.Getenv("XRAY_XDRIVE_REDIS_PASSWORD")}
	if user := os.Getenv("XRAY_XDRIVE_REDIS_USER"); user != "" {
		secrets = append([]string{user}, secrets...)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	config := &Config{
		Service: "db", Endpoint: endpoint, Db: &DBConfig{Prefix: newSessionID()}, Secrets: secrets,
		SegmentBytes: 32768, PollIntervalMs: 10, MaxPollIntervalMs: 50,
	}
	settings := &internet.MemoryStreamConfig{ProtocolSettings: config}
	if os.Getenv("XRAY_XDRIVE_REDIS_PLAINTEXT") != "1" {
		settings.SecuritySettings = &tls.Config{UseSystemCa: true}
	}
	store, err := newDBStorage(settings, config)
	if err != nil {
		t.Fatal(err)
	}
	s := store.(*redisStorage)
	defer s.Close()
	defer func() {
		ids, err := s.List(ctx, streamsDir)
		if err != nil || len(ids) == 0 {
			t.Errorf("missing stream index: %v", err)
		}
		for _, id := range ids {
			if err := s.Delete(ctx, sessionPrefix(id.Name)); err != nil {
				t.Error(err)
			}
			for _, p := range []string{uplinkPrefix(id.Name), downlinkPrefix(id.Name)} {
				if names, err := s.listWAL(ctx, p, 0); err != nil || len(names) != 0 {
					t.Errorf("index cleanup: %v %v", names, err)
				}
			}
			if _, err := s.Get(ctx, objectName(downlinkPrefix(id.Name), 0, segSuffix)); err != errNotFound {
				t.Errorf("cleanup: %v", err)
			}
		}
		if err := s.client.Exec(ctx, "DEL", s.prefix+sessionsDir); err != nil {
			t.Error(err)
		}
	}()
	checkWALCursor(t, s)
	checkTransport(t, ctx, settings)
}

func checkTransport(t *testing.T, ctx context.Context, settings *internet.MemoryStreamConfig) {
	t.Helper()
	settings.OwnerCtx = ctx
	accepted := make(chan stat.Connection, 1)
	listener, err := Serve(ctx, net.LocalHostIP, 0, settings, func(_ context.Context, c stat.Connection) { accepted <- c })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := Dial(ctx, net.TCPDestination(net.AnyIP, 0), settings)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server stat.Connection
	select {
	case server = <-accepted:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer server.Close()
	deadline, _ := ctx.Deadline()
	client.SetDeadline(deadline)
	server.SetDeadline(deadline)
	payload := bytes.Repeat([]byte{0, 1, 255, 92}, 65536)
	for _, pair := range [][2]stat.Connection{{client, server}, {server, client}} {
		if _, err := pair[0].Write(payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(pair[1], got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("transfer failed: %v", err)
		}
	}
}
