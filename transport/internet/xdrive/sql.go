package xdrive

import (
	"context"
	"database/sql"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/dbwire"
)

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
	options  *DBConfig
	mu       sync.Mutex
	cache    map[string][]byte
	revision uint64
	pending  *sqlDelete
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
	var e *dbwire.ServerError
	if !errors.As(cause, &e) || (s.postgres && e.Code != "42P01") || (!s.postgres && e.Code != "1146") {
		return cause
	}
	if !s.postgres {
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
	var pg *dbwire.ServerError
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
		return s.listSegments(ctx, prefix, "", 0)
	}
	return s.query(ctx, `SELECT name FROM xdrive_objects WHERE folder=? AND dir=?`, s.folder, prefix)
}

func (s *sqlStorage) listWAL(ctx context.Context, prefix string, next int64) ([]Entry, error) {
	if s.owner {
		return s.List(ctx, prefix)
	}
	return s.listSegments(ctx, prefix, walLowerBound(next), next)
}

func (s *sqlStorage) listSegments(ctx context.Context, prefix, lower string, next int64) ([]Entry, error) {
	const from = " FROM xdrive_objects WHERE folder=? AND dir=? AND name>=?"
	count := s.options.PrefetchCount
	if count == 0 {
		return s.query(ctx, "SELECT name"+from, s.folder, prefix, lower)
	}
	s.mu.Lock()
	// Reserve keys before querying. A concurrent write, delete or newer
	// listing must not let an older result repopulate an invalidated key.
	s.revision++
	revision := s.revision
	s.cache = make(map[string][]byte, count)
	args := make([]any, 0, count+4)
	for i := range count {
		path := objectName(prefix, next+int64(i), segSuffix)
		s.cache[path] = nil
		_, name := sqlObjectParts(path)
		args = append(args, name)
	}
	s.mu.Unlock()
	args = append(args, int64(s.options.PrefetchBytes/count), s.folder, prefix, lower)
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
