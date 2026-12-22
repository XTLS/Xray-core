package xdrive

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
	"github.com/lib/pq"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// Accept only an authority. Credentials, database and transport policy are
// configured separately and never parsed as driver options.
func sqlEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || strings.ContainsAny(raw, "?#%") || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("sql endpoint must be postgres://host[:port] or mysql://host[:port]")
	}
	port := u.Port()
	switch u.Scheme {
	case "postgres":
		if port == "" {
			port = "5432"
		}
	case "mysql":
		if port == "" {
			port = "3306"
		}
	default:
		return nil, errors.New("unsupported sql endpoint scheme")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || (strings.ContainsAny(u.Host, "[]") && net.ParseIP(u.Hostname()) == nil) || (strings.Contains(u.Hostname(), ":") && !strings.HasPrefix(u.Host, "[")) {
		return nil, errors.New("invalid sql endpoint")
	}
	u.Host = net.JoinHostPort(u.Hostname(), strconv.FormatUint(p, 10))
	return u, nil
}

// lib/pq uses DialContext when available and requires both legacy methods.
type postgresDialer func(context.Context, string, string) (net.Conn, error)

func (d postgresDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d(ctx, network, addr)
}

func (d postgresDialer) Dial(network, addr string) (net.Conn, error) {
	return d(context.Background(), network, addr)
}

func (d postgresDialer) DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return d(ctx, network, addr)
}

func postgresTLS(ctx context.Context, conn net.Conn, cfg *tls.Config) (net.Conn, error) {
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	if len(cfg.NextProtos) == 0 {
		// PostgreSQL SSLRequest: length 8, request code 80877103.
		if _, err := conn.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
			return nil, err
		}
		var response [1]byte
		if _, err := io.ReadFull(conn, response[:]); err != nil {
			return nil, err
		}
		if response[0] != 'S' {
			return nil, errors.New("PostgreSQL refused TLS")
		}
	}
	client := tls.Client(conn, cfg)
	if err := client.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if len(cfg.NextProtos) != 0 && client.ConnectionState().NegotiatedProtocol != "postgresql" {
		return nil, errors.New("PostgreSQL direct TLS requires postgresql ALPN")
	}
	return client, client.SetDeadline(time.Time{})
}

func openSQL(stream *internet.MemoryStreamConfig, u *url.URL, n *SQLConfig, secrets []string) (*sql.DB, error) {
	dest, err := xnet.ParseDestination("tcp:" + u.Host)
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
	var secure *tls.Config
	if cfg := xtls.ConfigFromStreamSettings(stream); cfg != nil {
		secure = cfg.GetTLSConfig(xtls.WithDestination(dest))
		// Only an explicit PostgreSQL ALPN selects direct TLS (PostgreSQL 17+).
		if u.Scheme != "postgres" || len(secure.NextProtos) != 1 || secure.NextProtos[0] != "postgresql" {
			secure.NextProtos = nil
		}
	}
	connect := serviceDial(context.Background(), stream, func(ctx context.Context, conn net.Conn, _ xnet.Destination) (net.Conn, error) {
		if u.Scheme == "postgres" && secure != nil {
			client, err := postgresTLS(ctx, conn, secure)
			if err != nil {
				conn.Close()
			}
			return client, err
		}
		return conn, nil
	})
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return connect(ctx, "tcp", u.Host)
	}
	if u.Scheme == "postgres" {
		// The dialer completes TLS before pq sends credentials. No DSN or
		// environment overrides, global TLS registry or plaintext retry.
		connector, err := pq.NewConnectorConfig(pq.Config{
			Host: u.Hostname(), Port: uint16(dest.Port), Database: n.Name,
			User: secrets[0], Password: secrets[1], ConnectTimeout: 5 * time.Second,
			SSLMode: pq.SSLModeDisable,
		})
		if err != nil {
			return nil, err
		}
		connector.Dialer(postgresDialer(dial))
		return sql.OpenDB(connector), nil
	}
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.DBName = "tcp", u.Host, n.Name
	cfg.User, cfg.Passwd = secrets[0], secrets[1]
	cfg.DialFunc, cfg.TLS = dial, secure
	cfg.Timeout = 5 * time.Second
	cfg.ReadTimeout, cfg.WriteTimeout = 10*time.Second, 10*time.Second
	cfg.Logger = &mysql.NopLogger{}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(connector), nil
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

type sqlPool struct {
	db         *sql.DB
	postgres   bool
	mu         sync.RWMutex
	statements map[string]*sql.Stmt
}

// Only fixed templates and bounded placeholder counts form cache keys.
// Prepare lazily: storage creation holds sharedMu and must not perform I/O.
func (p *sqlPool) prepare(ctx context.Context, query string) (*sql.Stmt, error) {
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

func (p *sqlPool) close() error {
	p.mu.Lock()
	stmts := p.statements
	p.statements = nil
	p.mu.Unlock()
	for _, stmt := range stmts {
		stmt.Close()
	}
	return p.db.Close()
}

func (p *sqlPool) exec(ctx context.Context, q string, args ...any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stmt, err := p.prepare(ctx, q)
	if err != nil {
		return err
	}
	_, err = stmt.ExecContext(ctx, args...)
	return err
}

func (p *sqlPool) rows(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	stmt, err := p.prepare(ctx, q)
	if err != nil {
		return nil, err
	}
	return stmt.QueryContext(ctx, args...)
}

type sqlStorage struct {
	*sqlPool
	folder   string
	owner    bool
	options  *SQLConfig
	mu       sync.Mutex
	hint     int64
	cache    map[string][]byte
	revision uint64
	pending  *sqlDelete
}

func sqlOptions(c *Config) *SQLConfig {
	m := c.Sql
	if m == nil {
		return nil
	}
	n := &SQLConfig{MaxOpenConns: m.GetMaxOpenConns(), MaxIdleConns: m.GetMaxIdleConns()}
	n.AutoCreateTable = new(m.AutoCreateTable == nil || m.GetAutoCreateTable())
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

	n.Name = m.Name
	n.Endpoint = m.Endpoint
	if u, err := sqlEndpoint(m.Endpoint); err == nil {
		n.Endpoint = u.String()
	}
	return n
}

func ValidateSQLConfig(c *Config) error {
	if c == nil || c.Sql == nil {
		return errors.New("missing sql configuration")
	}
	if len(c.Secrets) != 2 || c.Secrets[0] == "" || c.Secrets[1] == "" || strings.ContainsRune(c.Secrets[0], 0) || strings.ContainsRune(c.Secrets[1], 0) {
		return errors.New("sql needs a username and password in secrets")
	}
	if len(c.RemoteFolder) == 0 || len(c.RemoteFolder) > 128 || !utf8.ValidString(c.RemoteFolder) || strings.ContainsRune(c.RemoteFolder, 0) {
		return errors.New("sql needs a 1-128 byte UTF-8 remoteFolder without NUL")
	}
	if strings.TrimSpace(c.Sql.GetName()) == "" || strings.ContainsRune(c.Sql.GetName(), 0) {
		return errors.New("sql needs a database")
	}
	if _, err := sqlEndpoint(c.Sql.GetEndpoint()); err != nil {
		return err
	}
	n := sqlOptions(c)
	if n.DeleteBatchSize > 64 {
		return errors.New("sql deleteBatchSize must not exceed 64")
	}
	if n.PrefetchCount > 32 || n.PrefetchBytes > 8<<20 || n.PrefetchBytes < n.PrefetchCount {
		return errors.New("sql prefetch requires at most 32 segments and up to 8 MiB, with at least one byte per segment")
	}
	if n.MaxOpenConns > 128 || n.MaxIdleConns > n.MaxOpenConns {
		return errors.New("sql requires maxIdleConns <= maxOpenConns <= 128")
	}
	return nil
}

func newSQLStorage(stream *internet.MemoryStreamConfig, c *Config) (backend, error) {
	if err := ValidateSQLConfig(c); err != nil {
		return nil, err
	}
	n := sqlOptions(c)
	u, _ := sqlEndpoint(n.Endpoint)
	db, err := openSQL(stream, u, n, c.Secrets)
	if err != nil {
		return nil, err
	}
	pool := &sqlPool{db: db, postgres: u.Scheme == "postgres", statements: make(map[string]*sql.Stmt)}
	db.SetMaxOpenConns(int(n.MaxOpenConns))
	db.SetMaxIdleConns(int(n.MaxIdleConns))
	db.SetConnMaxIdleTime(time.Minute)
	db.SetConnMaxLifetime(10 * time.Minute)
	return &sqlStorage{sqlPool: pool, folder: c.RemoteFolder, owner: true, options: n}, nil
}

// storageOwner retains the root until all sessions have been released.
func (s *sqlStorage) session() backend {
	return &sqlStorage{sqlPool: s.sqlPool, folder: s.folder, options: s.options}
}

func (s *sqlStorage) Close() error {
	if s.owner {
		return s.sqlPool.close()
	}
	s.mu.Lock()
	s.cache = nil
	s.revision++
	s.mu.Unlock()
	return nil
}

func sqlObjectParts(path string) (string, string) {
	i := strings.LastIndexByte(path, '/')
	if i < 0 {
		return "", path
	}
	return path[:i], path[i+1:]
}

func (s *sqlStorage) invalidate(path string) {
	s.mu.Lock()
	delete(s.cache, path)
	s.mu.Unlock()
}

func (s *sqlStorage) createMissingTable(ctx context.Context, cause error) error {
	if !s.options.GetAutoCreateTable() {
		return cause
	}
	ddl := `CREATE TABLE IF NOT EXISTS xdrive_objects (
    folder VARCHAR(128) COLLATE "C" NOT NULL,
    dir VARCHAR(128) COLLATE "C" NOT NULL,
    name VARCHAR(128) COLLATE "C" NOT NULL,
    payload BYTEA NOT NULL,
    PRIMARY KEY (folder, dir, name)
)`
	if s.postgres {
		var e *pq.Error
		if !errors.As(cause, &e) || e.Code != "42P01" {
			return cause
		}
	} else {
		var e *mysql.MySQLError
		if !errors.As(cause, &e) || e.Number != 1146 {
			return cause
		}
		ddl = `CREATE TABLE IF NOT EXISTS xdrive_objects (
    folder VARBINARY(128) NOT NULL,
    dir VARBINARY(128) NOT NULL,
    name VARBINARY(128) NOT NULL,
    payload LONGBLOB NOT NULL,
    PRIMARY KEY (folder, dir, name)
)`
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, ddl)
	// Two peers can race in PostgreSQL's catalog even with IF NOT EXISTS.
	// Retry the original operation once; it still fails if the table is absent.
	var pg *pq.Error
	if s.postgres && errors.As(err, &pg) && (pg.Code == "42P07" || (pg.Code == "23505" && pg.Constraint == "pg_type_typname_nsp_index")) {
		return nil
	}
	return err
}

func (s *sqlStorage) Put(ctx context.Context, path string, data []byte) error {
	defer s.invalidate(path)
	dir, name := sqlObjectParts(path)
	if data == nil {
		data = []byte{}
	}
	const insert = "INSERT INTO xdrive_objects (folder,dir,name,payload) VALUES (?,?,?,?)"
	q := insert + " ON CONFLICT (folder,dir,name) DO UPDATE SET payload=EXCLUDED.payload"
	if !s.postgres {
		q = insert + " ON DUPLICATE KEY UPDATE payload=VALUES(payload)"
	}
	err := s.exec(ctx, q, s.folder, dir, name, data)
	if err != nil && dir == sessionsDir {
		if err = s.createMissingTable(ctx, err); err == nil {
			err = s.exec(ctx, q, s.folder, dir, name, data)
		}
	}
	return err
}

func (s *sqlStorage) Get(ctx context.Context, path string) ([]byte, error) {
	dir, name := sqlObjectParts(path)
	if !s.owner && s.options.PrefetchCount != 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		// Concurrent Get calls may finish out of order. This is only a
		// prefetch hint, never a lower bound on the names returned by List.
		if seq, ok := parseEntry(name); ok {
			s.hint = max(s.hint, seq+1)
		}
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
	stmt, err := s.prepare(ctx, `SELECT CASE WHEN OCTET_LENGTH(payload) <= ? THEN payload END FROM xdrive_objects WHERE folder=? AND dir=? AND name=?`)
	if err != nil {
		return nil, err
	}
	err = stmt.QueryRowContext(ctx, maxSegmentBytes, s.folder, dir, name).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	if err == nil && data == nil {
		return nil, errors.New("SQL object exceeds segment limit")
	}
	return data, err
}

func (s *sqlStorage) Delete(ctx context.Context, path string) error {
	defer s.invalidate(path)
	dir, name := sqlObjectParts(path)
	if dir == streamsDir {
		// Delete both directions of this session, never a similarly named session.
		return s.exec(ctx, `DELETE FROM xdrive_objects WHERE folder=? AND dir IN (?,?)`, s.folder, uplinkPrefix(name), downlinkPrefix(name))
	}
	if !s.owner && s.options.DeleteBatchSize > 1 && ctx.Done() != nil && strings.HasSuffix(dir, "/"+uplinkDir) {
		return s.deleteSegment(ctx, dir, name)
	}
	return s.exec(ctx, `DELETE FROM xdrive_objects WHERE folder=? AND dir=? AND name=?`, s.folder, dir, name)
}

type sqlDelete struct {
	dir    string
	cancel <-chan struct{}
	done   chan struct{}
	args   []any
	err    error
}

// The WAL already issues concurrent discards. Yield once to combine ready
// peers, without serializing later batches or reporting success before SQL.
func (s *sqlStorage) deleteSegment(ctx context.Context, dir, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	b := s.pending
	if b != nil && b.dir == dir && b.cancel == ctx.Done() {
		b.args = append(b.args, name)
		if len(b.args)-2 >= int(s.options.DeleteBatchSize) {
			s.pending = nil
		}
		s.mu.Unlock()
		<-b.done
		return b.err
	}
	b = &sqlDelete{dir: dir, cancel: ctx.Done(), done: make(chan struct{}), args: []any{s.folder, dir, name}}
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
	for n := len(b.args) - 2; n&(n-1) != 0; n++ {
		b.args = append(b.args, name)
	}
	q := "DELETE FROM xdrive_objects WHERE folder=? AND dir=? AND name IN (?" + strings.Repeat(",?", len(b.args)-3) + ")"
	b.err = s.exec(ctx, q, b.args...)
	close(b.done)
	return b.err
}

func (s *sqlStorage) List(ctx context.Context, prefix string) ([]Entry, error) {
	if prefix == streamsDir {
		dirs, err := s.query(ctx, `SELECT DISTINCT dir FROM xdrive_objects WHERE folder=? AND dir >= 'streams/' AND dir < 'streams0'`, s.folder)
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
		return s.listSegments(ctx, prefix)
	}
	return s.query(ctx, `SELECT name FROM xdrive_objects WHERE folder=? AND dir=?`, s.folder, prefix)
}

func (s *sqlStorage) listSegments(ctx context.Context, prefix string) ([]Entry, error) {
	const from = " FROM xdrive_objects WHERE folder=? AND dir=?"
	count := s.options.PrefetchCount
	if count == 0 {
		return s.query(ctx, "SELECT name"+from, s.folder, prefix)
	}
	s.mu.Lock()
	start := s.hint
	// Reserve keys before querying. A concurrent write, delete or newer
	// listing must not let an older result repopulate an invalidated key.
	s.revision++
	revision := s.revision
	s.cache = make(map[string][]byte, count)
	args := make([]any, 0, count+4)
	for i := range count {
		path := objectName(prefix, start+int64(i), segSuffix)
		s.cache[path] = nil
		_, name := sqlObjectParts(path)
		args = append(args, name)
	}
	s.mu.Unlock()
	args = append(args, int64(s.options.PrefetchBytes/count), s.folder, prefix)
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

func (s *sqlStorage) query(ctx context.Context, q string, args ...any) ([]Entry, error) {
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
