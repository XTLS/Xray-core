package xdrive

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/xtls/xray-core/common/dbwire"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

type databaseEndpoint struct {
	*url.URL
	destination         xnet.Destination
	database, namespace string
	index               uint32
}

// SQL identifiers cannot be bound as parameters. Keep them portable and
// reject names that PostgreSQL would silently truncate.
var tableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)

func dbEndpoint(raw string) (*databaseEndpoint, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "?#%") || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("invalid database endpoint")
	}
	database, namespace, hasTable := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	if !validDBPart(database) || (u.Scheme == "redis" && hasTable) {
		return nil, errors.New("expected /database/table for SQL or /index for Redis")
	}
	endpoint := &databaseEndpoint{URL: u, database: database, namespace: namespace}
	port := u.Port()
	switch u.Scheme {
	case "postgres":
		if port == "" {
			port = "5432"
		}
	case "redis":
		index, err := strconv.ParseUint(database, 10, 31)
		if err != nil {
			return nil, errors.New("invalid redis database index")
		}
		endpoint.index = uint32(index)
		if port == "" {
			port = "6379"
		}
	case "mysql":
		if port == "" {
			port = "3306"
		}
	default:
		return nil, errors.New("unsupported database endpoint scheme")
	}
	if u.Scheme != "redis" && !tableName.MatchString(namespace) {
		return nil, errors.New("invalid SQL table name")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || (strings.ContainsAny(u.Host, "[]") && net.ParseIP(u.Hostname()) == nil) || (strings.Contains(u.Hostname(), ":") && !strings.HasPrefix(u.Host, "[")) {
		return nil, errors.New("invalid database endpoint")
	}
	u.Host = net.JoinHostPort(u.Hostname(), strconv.FormatUint(p, 10))
	endpoint.destination = xnet.TCPDestination(xnet.ParseAddress(u.Hostname()), xnet.Port(p))
	return endpoint, nil
}

func validDBPart(part string) bool {
	return part != "" && part != "." && part != ".." && len(part) <= 128 && utf8.ValidString(part) && !strings.ContainsAny(part, "/\\{}\x00\r\n ")
}

func newDBStorage(stream *internet.MemoryStreamConfig, config *Config) (backend, error) {
	u, n, err := parseDB(config)
	if err != nil {
		return nil, err
	}

	if stream == nil {
		stream = &internet.MemoryStreamConfig{}
	} else if front := stream.Destination; front != nil && front.Address == xnet.AnyIP && front.Port == 0 {
		// VLESS represents an omitted outbound address and port as 0.0.0.0:0.
		stream = new(*stream)
		stream.Destination = nil
	}
	connect := serviceDial(context.Background(), stream, func(_ context.Context, conn net.Conn, _ xnet.Destination) (net.Conn, error) {
		return conn, nil
	})
	dial := func(ctx context.Context) (net.Conn, error) { return connect(ctx, "tcp", u.Host) }
	postgres := u.Scheme == "postgres"
	var handshake func(context.Context, net.Conn) (net.Conn, error)
	if cfg := xtls.ConfigFromStreamSettings(stream); cfg != nil {
		secure := cfg.GetTLSConfig(xtls.WithDestination(u.destination))
		secure.NextProtos = nil
		if postgres {
			secure.NextProtos = []string{"postgresql"}
		}
		// The dialect determines when TLS starts. Xray owns SNI, trust and ALPN.
		handshake = func(ctx context.Context, raw net.Conn) (net.Conn, error) {
			client := xtls.Client(raw, secure).(xtls.Interface)
			if err := client.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			if postgres && client.NegotiatedProtocol() != "postgresql" {
				return nil, errors.New("PostgreSQL direct TLS requires postgresql ALPN")
			}
			return client, nil
		}
	} else if stream.SecurityType != "" || stream.SecuritySettings != nil {
		return nil, errors.New("database transport requires TLS or no security settings")
	}
	if u.Scheme == "redis" {
		client := dbwire.NewRedis(func(ctx context.Context) (net.Conn, error) {
			raw, err := dial(ctx)
			if err != nil || handshake == nil {
				return raw, err
			}
			conn, err := handshake(ctx, raw)
			if err != nil {
				raw.Close()
			}
			return conn, err
		}, config.Secrets, u.index)
		return &redisStorage{client: client, prefix: "{" + u.namespace + "}:", owner: true}, nil
	}
	db := sql.OpenDB(&dbwire.Connector{Dial: dial, TLS: handshake, Postgres: postgres, Database: u.database, User: config.Secrets[0], Password: config.Secrets[1]})
	table := "`" + u.namespace + "`"
	if postgres {
		table = `"` + u.namespace + `"`
	}
	pool := &dbPool{db: db, table: table, postgres: postgres, statements: make(map[string]*sql.Stmt)}
	db.SetMaxOpenConns(int(n.MaxOpenConns))
	db.SetMaxIdleConns(int(n.MaxIdleConns))
	db.SetConnMaxIdleTime(time.Minute)
	db.SetConnMaxLifetime(10 * time.Minute)
	return &dbStorage{dbPool: pool, owner: true, options: n}, nil
}

func dbOptions(m *DBConfig) *DBConfig {
	n := &DBConfig{MaxOpenConns: m.GetMaxOpenConns(), MaxIdleConns: m.GetMaxIdleConns()}
	n.AutoCreateTable = new(m == nil || m.AutoCreateTable == nil || m.GetAutoCreateTable())
	n.DeleteBatchSize = m.GetDeleteBatchSize()
	if n.DeleteBatchSize == 0 {
		n.DeleteBatchSize = 8
	}
	if !m.GetDisablePrefetch() {
		n.PrefetchCount = m.GetPrefetchCount()
		if n.PrefetchCount == 0 {
			n.PrefetchCount = 8
		}
		n.PrefetchBytes = m.GetPrefetchBytes()
		if n.PrefetchBytes == 0 {
			n.PrefetchBytes = 4 << 20
		}
	}
	if n.MaxOpenConns == 0 {
		n.MaxOpenConns = 8
	}
	if n.MaxIdleConns == 0 {
		n.MaxIdleConns = min(4, n.MaxOpenConns)
	}

	return n
}

func ValidateDBConfig(c *Config) error {
	_, _, err := parseDB(c)
	return err
}

func parseDB(c *Config) (*databaseEndpoint, *DBConfig, error) {
	if c == nil || c.Endpoint == "" {
		return nil, nil, errors.New("db requires an endpoint")
	}
	u, err := dbEndpoint(c.Endpoint)
	if err != nil {
		return nil, nil, err
	}

	if u.Scheme == "redis" {
		u.namespace = cmp.Or(c.Db.GetPrefix(), "xdrive")
		if !validDBPart(u.namespace) {
			return nil, nil, errors.New("invalid Redis prefix")
		}
		if (len(c.Secrets) != 1 && len(c.Secrets) != 2) || c.Secrets[0] == "" || c.Secrets[len(c.Secrets)-1] == "" {
			return nil, nil, errors.New("redis needs a password or username and password in secrets")
		}
		if d := c.Db; d != nil && (d.AutoCreateTable != nil || d.DeleteBatchSize != 0 ||
			d.PrefetchCount != 0 || d.PrefetchBytes != 0 || d.DisablePrefetch ||
			d.MaxOpenConns != 0 || d.MaxIdleConns != 0) {
			return nil, nil, errors.New("Redis only supports db.prefix")
		}
		return u, nil, nil
	}
	if c.Db.GetPrefix() != "" {
		return nil, nil, errors.New("SQL uses the table in endpoint, not db.prefix")
	}
	if len(c.Secrets) != 2 || c.Secrets[0] == "" || c.Secrets[1] == "" || strings.ContainsRune(c.Secrets[0], 0) || strings.ContainsRune(c.Secrets[1], 0) {
		return nil, nil, errors.New("db needs a username and password in secrets")
	}
	n := dbOptions(c.Db)
	if n.DeleteBatchSize > 64 {
		return nil, nil, errors.New("db deleteBatchSize must not exceed 64")
	}
	if n.PrefetchCount > 32 || n.PrefetchBytes > 8<<20 || n.PrefetchBytes < n.PrefetchCount {
		return nil, nil, errors.New("db prefetch requires at most 32 segments and up to 8 MiB, with at least one byte per segment")
	}
	if n.MaxOpenConns > 128 || n.MaxIdleConns > n.MaxOpenConns {
		return nil, nil, errors.New("db requires maxIdleConns <= maxOpenConns <= 128")
	}
	return u, n, nil
}

// Only fixed internal templates use '?' markers, never literals or user SQL.
// Number them once per prepared statement, not on every execution.
func postgresParams(q string) string {
	var b strings.Builder
	for i := 1; ; i++ {
		before, after, ok := strings.Cut(q, "?")
		b.WriteString(before)
		if !ok {
			return b.String()
		}
		b.WriteByte('$')
		b.WriteString(strconv.Itoa(i))
		q = after
	}
}

type dbPool struct {
	db         *sql.DB
	table      string
	postgres   bool
	mu         sync.RWMutex
	statements map[string]*sql.Stmt
}

// Only fixed templates and bounded placeholder counts form cache keys.
// Prepare lazily: storage creation holds sharedMu and must not perform I/O.
func (p *dbPool) prepare(ctx context.Context, query string) (*sql.Stmt, error) {
	p.mu.RLock()
	if p.statements == nil {
		p.mu.RUnlock()
		return nil, sql.ErrConnDone
	}
	stmt := p.statements[query]
	p.mu.RUnlock()
	if stmt != nil {
		return stmt, nil
	}
	text := query
	if p.postgres {
		text = postgresParams(query)
	}
	stmt, err := p.db.PrepareContext(ctx, text)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	existing := p.statements[query]
	if p.statements != nil && existing == nil {
		p.statements[query] = stmt
		p.mu.Unlock()
		return stmt, nil
	}
	p.mu.Unlock()
	stmt.Close()
	if existing == nil {
		return nil, sql.ErrConnDone
	}
	return existing, nil
}

func (p *dbPool) close() error {
	p.mu.Lock()
	stmts := p.statements
	p.statements = nil
	p.mu.Unlock()
	for _, stmt := range stmts {
		stmt.Close()
	}
	return p.db.Close()
}

func (p *dbPool) exec(ctx context.Context, q string, args ...any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stmt, err := p.prepare(ctx, q)
	if err != nil {
		return err
	}
	_, err = stmt.ExecContext(ctx, args...)
	return err
}

func (p *dbPool) rows(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	stmt, err := p.prepare(ctx, q)
	if err != nil {
		return nil, err
	}
	return stmt.QueryContext(ctx, args...)
}

type dbStorage struct {
	*dbPool

	owner    bool
	options  *DBConfig
	mu       sync.Mutex
	cache    map[string][]byte
	revision uint64
	pending  *dbDelete
}

// storageOwner retains the root until all sessions have been released.
func (s *dbStorage) session() backend {
	return &dbStorage{dbPool: s.dbPool, options: s.options}
}

func (s *dbStorage) Close() error {
	if s.owner {
		return s.dbPool.close()
	}
	s.mu.Lock()
	s.cache = nil
	s.revision++
	s.mu.Unlock()
	return nil
}

func dbObjectParts(path string) (string, string) {
	i := strings.LastIndexByte(path, '/')
	if i < 0 {
		return "", path
	}
	return path[:i], path[i+1:]
}

func (s *dbStorage) invalidate(path string) {
	s.mu.Lock()
	delete(s.cache, path)
	s.mu.Unlock()
}

func (s *dbStorage) createMissingTable(ctx context.Context, cause error) error {
	if !s.options.GetAutoCreateTable() {
		return cause
	}
	ddl := `CREATE TABLE IF NOT EXISTS ` + s.table + ` (
    parent VARCHAR(128) COLLATE "C" NOT NULL,
    name VARCHAR(128) COLLATE "C" NOT NULL,
    payload BYTEA NOT NULL,
    PRIMARY KEY (parent, name)
)`
	var e *dbwire.ServerError
	if !errors.As(cause, &e) || (s.postgres && e.Code != "42P01") || (!s.postgres && e.Code != "1146") {
		return cause
	}
	if !s.postgres {
		ddl = `CREATE TABLE IF NOT EXISTS ` + s.table + ` (
    parent VARBINARY(128) NOT NULL,
    name VARBINARY(128) NOT NULL,
    payload LONGBLOB NOT NULL,
    PRIMARY KEY (parent, name)
)`
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, ddl)
	// Two peers can race in PostgreSQL's catalog even with IF NOT EXISTS.
	// Retry the original operation once; it still fails if the table is absent.
	var pg *dbwire.ServerError
	if s.postgres && errors.As(err, &pg) && (pg.Code == "42P07" || (pg.Code == "23505" && pg.Constraint == "pg_type_typname_nsp_index")) {
		return nil
	}
	return err
}

func (s *dbStorage) Put(ctx context.Context, path string, data []byte) error {
	defer s.invalidate(path)
	dir, name := dbObjectParts(path)
	if data == nil {
		data = []byte{}
	}
	insert := "INSERT INTO " + s.table + " (parent,name,payload) VALUES (?,?,?)"
	q := insert + " ON CONFLICT (parent,name) DO UPDATE SET payload=EXCLUDED.payload"
	if !s.postgres {
		q = insert + " ON DUPLICATE KEY UPDATE payload=VALUES(payload)"
	}
	err := s.exec(ctx, q, dir, name, data)
	if err != nil && dir == sessionsDir {
		if err = s.createMissingTable(ctx, err); err == nil {
			err = s.exec(ctx, q, dir, name, data)
		}
	}
	return err
}

func (s *dbStorage) Get(ctx context.Context, path string) ([]byte, error) {
	dir, name := dbObjectParts(path)
	if !s.owner && s.options.PrefetchCount != 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		data := s.cache[path]
		delete(s.cache, path)
		s.mu.Unlock()
		if data != nil {
			return data, nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var data []byte
	stmt, err := s.prepare(ctx, `SELECT CASE WHEN OCTET_LENGTH(payload) <= ? THEN payload END FROM `+s.table+` WHERE parent=? AND name=?`)
	if err != nil {
		return nil, err
	}
	err = stmt.QueryRowContext(ctx, maxSegmentBytes, dir, name).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	if err == nil && data == nil {
		return nil, errors.New("database object exceeds segment limit")
	}
	return data, err
}

func (s *dbStorage) Delete(ctx context.Context, path string) error {
	defer s.invalidate(path)
	dir, name := dbObjectParts(path)
	if dir == streamsDir {
		// Delete both directions of this session, never a similarly named session.
		return s.exec(ctx, `DELETE FROM `+s.table+` WHERE parent IN (?,?)`, uplinkPrefix(name), downlinkPrefix(name))
	}
	if !s.owner && s.options.DeleteBatchSize > 1 && ctx.Done() != nil && strings.HasSuffix(dir, "/"+uplinkDir) {
		return s.deleteSegment(ctx, dir, name)
	}
	return s.exec(ctx, `DELETE FROM `+s.table+` WHERE parent=? AND name=?`, dir, name)
}

type dbDelete struct {
	dir    string
	cancel <-chan struct{}
	done   chan struct{}
	args   []any
	err    error
}

// The WAL already issues concurrent discards. Yield once to combine ready
// peers, without serializing later batches or reporting success before SQL.
func (s *dbStorage) deleteSegment(ctx context.Context, dir, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	b := s.pending
	if b != nil && b.dir == dir && b.cancel == ctx.Done() {
		b.args = append(b.args, name)
		if len(b.args)-1 >= int(s.options.DeleteBatchSize) {
			s.pending = nil
		}
		s.mu.Unlock()
		<-b.done
		return b.err
	}
	b = &dbDelete{dir: dir, cancel: ctx.Done(), done: make(chan struct{}), args: []any{dir, name}}
	s.pending = b
	s.mu.Unlock()
	runtime.Gosched()
	s.mu.Lock()
	if s.pending == b {
		s.pending = nil
	}
	s.mu.Unlock()
	// Repeating a key in IN is harmless and bounds the pool to seven
	// prepared delete shapes (1, 2, 4, ..., 64), regardless of scheduling.
	for n := len(b.args) - 1; n&(n-1) != 0; n++ {
		b.args = append(b.args, name)
	}
	q := "DELETE FROM " + s.table + " WHERE parent=? AND name IN (?" + strings.Repeat(",?", len(b.args)-2) + ")"
	b.err = s.exec(ctx, q, b.args...)
	close(b.done)
	return b.err
}

func (s *dbStorage) List(ctx context.Context, prefix string) ([]Entry, error) {
	if prefix == streamsDir {
		dirs, err := s.query(ctx, `SELECT DISTINCT parent FROM `+s.table+` WHERE parent >= 'streams/' AND parent < 'streams0'`)
		if err != nil {
			return nil, err
		}
		seen := make(map[string]bool)
		entries := dirs[:0]
		for _, dir := range dirs {
			id, _, _ := strings.Cut(strings.TrimPrefix(dir.Name, streamsDir+"/"), "/")
			if !seen[id] {
				seen[id] = true
				entries = append(entries, Entry{Name: id})
			}
		}
		return entries, nil
	}
	if !s.owner && strings.HasPrefix(prefix, streamsDir+"/") {
		return s.listSegments(ctx, prefix, "", 0)
	}
	return s.query(ctx, `SELECT name FROM `+s.table+` WHERE parent=?`, prefix)
}

func (s *dbStorage) listWAL(ctx context.Context, prefix string, next int64) ([]Entry, error) {
	if s.owner {
		return s.List(ctx, prefix)
	}
	return s.listSegments(ctx, prefix, walLowerBound(next), next)
}

func (s *dbStorage) listSegments(ctx context.Context, prefix, lower string, next int64) ([]Entry, error) {
	from := " FROM " + s.table + " WHERE parent=? AND name>=?"
	count := s.options.PrefetchCount
	if count == 0 {
		return s.query(ctx, "SELECT name"+from, prefix, lower)
	}
	s.mu.Lock()
	// Reserve keys before querying. A concurrent write, delete or newer
	// listing must not let an older result repopulate an invalidated key.
	s.revision++
	revision := s.revision
	s.cache = make(map[string][]byte, count)
	args := make([]any, 0, count+3)
	for i := range count {
		path := objectName(prefix, next+int64(i), segSuffix)
		s.cache[path] = nil
		_, name := dbObjectParts(path)
		args = append(args, name)
	}
	s.mu.Unlock()
	args = append(args, int64(s.options.PrefetchBytes/count), prefix, lower)
	q := "SELECT name, CASE WHEN name IN (?" + strings.Repeat(",?", int(count)-1) + ") AND OCTET_LENGTH(payload) <= ? THEN payload END" + from
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := s.rows(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []Entry
	var cache map[string][]byte
	for rows.Next() {
		var e Entry
		var data []byte
		if err := rows.Scan(&e.Name, &data); err != nil {
			return nil, err
		}
		entries = append(entries, e)
		if data != nil {
			if cache == nil {
				cache = make(map[string][]byte)
			}
			cache[prefix+"/"+e.Name] = data
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.revision == revision {
		for key := range cache {
			if _, ok := s.cache[key]; !ok {
				delete(cache, key)
			}
		}
		s.cache = cache
	}
	s.mu.Unlock()
	return entries, nil
}

func (s *dbStorage) query(ctx context.Context, q string, args ...any) ([]Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := s.rows(ctx, q, args...)
	if err != nil && s.owner {
		if err = s.createMissingTable(ctx, err); err == nil {
			rows, err = s.rows(ctx, q, args...)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []Entry
	for rows.Next() {
		var e Entry
		if err = rows.Scan(&e.Name); err != nil {
			return nil, err
		}
		result = append(result, e)
	}
	return result, rows.Err()
}

// Keep both directions and the collector index in the same Redis slot.
// Index first so a failed write cannot leave an undiscoverable stream.
const redisPut = `redis.call('SADD', KEYS[1], ARGV[1])
redis.call('ZADD', KEYS[3], 0, ARGV[2])
return redis.call('HSET', KEYS[2], ARGV[2], ARGV[3])`

const redisDelete = `redis.call('HDEL', KEYS[1], ARGV[1])
return redis.call('ZREM', KEYS[2], ARGV[1])`

const redisDrop = `redis.call('DEL', KEYS[2], KEYS[3], KEYS[4], KEYS[5])
return redis.call('SREM', KEYS[1], ARGV[1])`

type redisStorage struct {
	client *dbwire.RedisClient
	prefix string
	owner  bool
}

func (s *redisStorage) session() backend {
	return &redisStorage{client: s.client, prefix: s.prefix}
}

func (s *redisStorage) Close() error {
	if s.owner {
		return s.client.Close()
	}
	return nil
}

func redisStream(dir string) (string, bool) {
	rest, ok := strings.CutPrefix(dir, streamsDir+"/")
	id, direction, _ := strings.Cut(rest, "/")
	return id, ok && safeSessionID(id) && (direction == uplinkDir || direction == downlinkDir)
}

func redisObject(path string) (dir, name, id string, err error) {
	i := strings.LastIndexByte(path, '/')
	if i > 0 && i < len(path)-1 {
		dir, name = path[:i], path[i+1:]
		if dir == sessionsDir {
			return dir, name, "", nil
		}
		if id, ok := redisStream(dir); ok {
			return dir, name, id, nil
		}
	}
	return "", "", "", errors.New("invalid redis object path")
}

func (s *redisStorage) Put(ctx context.Context, path string, data []byte) error {
	dir, name, id, err := redisObject(path)
	if err != nil {
		return err
	}
	if len(data) > maxSegmentBytes {
		return errors.New("redis object exceeds segment limit")
	}
	if id == "" {
		return s.client.Put(ctx, data, "HSET", s.prefix+dir, name)
	}
	return s.client.Put(ctx, data, "EVAL", redisPut, "3", s.prefix+streamsDir, s.prefix+dir, s.prefix+dir+":wal", id, name)
}

func (s *redisStorage) Get(ctx context.Context, path string) ([]byte, error) {
	dir, name, _, err := redisObject(path)
	if err != nil {
		return nil, err
	}
	data, err := s.client.Get(ctx, s.prefix+dir, name, maxSegmentBytes)
	if err == nil && data == nil {
		return nil, errNotFound
	}
	return data, err
}

func (s *redisStorage) Delete(ctx context.Context, path string) error {
	if id, ok := strings.CutPrefix(path, streamsDir+"/"); ok && safeSessionID(id) {
		up, down := s.prefix+uplinkPrefix(id), s.prefix+downlinkPrefix(id)
		return s.client.Exec(ctx, "EVAL", redisDrop, "5", s.prefix+streamsDir, up, down, up+":wal", down+":wal", id)
	}
	dir, name, _, err := redisObject(path)
	if err != nil {
		return err
	}
	if dir != sessionsDir {
		return s.client.Exec(ctx, "EVAL", redisDelete, "2", s.prefix+dir, s.prefix+dir+":wal", name)
	}
	return s.client.Exec(ctx, "HDEL", s.prefix+dir, name)
}

func (s *redisStorage) List(ctx context.Context, prefix string) ([]Entry, error) {
	cmd := "HKEYS"
	if prefix == streamsDir {
		cmd = "SMEMBERS"
	} else if _, ok := redisStream(prefix); !ok && prefix != sessionsDir {
		return nil, errors.New("invalid redis directory")
	}
	return redisEntries(s.client.Names(ctx, cmd, s.prefix+prefix))
}

func (s *redisStorage) listWAL(ctx context.Context, prefix string, next int64) ([]Entry, error) {
	if _, ok := redisStream(prefix); !ok {
		return nil, errors.New("invalid redis stream directory")
	}
	min := "-"
	if lower := walLowerBound(next); lower != "" {
		min = "[" + lower
	}
	return redisEntries(s.client.Names(ctx, "ZRANGEBYLEX", s.prefix+prefix+":wal", min, "+"))
}

func redisEntries(names []string, err error) ([]Entry, error) {
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, len(names))
	for i, name := range names {
		entries[i].Name = name
	}
	return entries, nil
}
