// Package sqlwire implements only the prepared statements and result types
// used by XDRIVE. It is not a general SQL driver and has no global registry.
package sqlwire

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"time"
)

// A 16 MiB segment plus framing, parameters and object names.
const maxFrame = 17 << 20

var (
	errProtocol = errors.New("invalid SQL protocol message")
	unsupported = errors.New("unsupported XDRIVE SQL operation")
)

// ServerError deliberately excludes server text, which may echo user data.
type ServerError struct{ Code, Constraint string }

func (e *ServerError) Error() string { return "SQL server error " + e.Code }

// Connector opens a MySQL or PostgreSQL connection for sql.OpenDB.
// Dial supplies the transport. A nil TLS callback selects plaintext.
// Use Query only for read-only statements returning one or two columns.
// Queries may be retried on disconnect. Writes with RETURNING are unsupported.
type Connector struct {
	Dial                     func(context.Context) (net.Conn, error)
	TLS                      func(context.Context, net.Conn) (net.Conn, error)
	Postgres                 bool
	User, Password, Database string
}

func (c *Connector) Driver() driver.Driver { return c }

func (*Connector) Open(string) (driver.Conn, error) { return nil, unsupported }

type protocol interface {
	quit()
	login(context.Context, *Connector) error
	ping() error
	prepare(string) (uint32, int, error)
	closeStmt(uint32) error
	execute(uint32, []driver.NamedValue, int) error
	next([]driver.Value) error
}

type wire struct {
	net.Conn
	buf []byte
}

// database/sql owns the connection until Rows.Close and copies scanned
// byte slices before Next. Share scratch between requests and result rows,
// but don't pin a maximum-sized segment on every idle connection.
func (w *wire) scratch(n int) []byte {
	if cap(w.buf) >= n {
		return w.buf[:n]
	}
	b := make([]byte, n)
	w.retain(b)
	return b
}

func (w *wire) retain(b []byte) {
	if cap(b) <= 256<<10 {
		w.buf = b[:0]
	}
}

// Only a protocol's end-of-result marker may produce io.EOF.
func (w *wire) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (w *wire) send(b []byte) error {
	n, err := w.Write(b)
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func (w *wire) startTLS(ctx context.Context, c *Connector) error {
	if c.TLS == nil {
		return nil
	}
	client, err := c.TLS(ctx, w.Conn)
	if err == nil {
		w.Conn = client
	}
	return err
}

func (c *Connector) Connect(ctx context.Context) (driver.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := c.Dial(ctx)
	if err != nil {
		return nil, err
	}
	w := &wire{Conn: raw}
	conn := &connection{raw: raw, protocol: &mysql{wire: w}}
	if c.Postgres {
		conn.protocol = &postgres{wire: w}
	}
	if err = conn.begin(ctx); err == nil {
		err = conn.finish(conn.login(ctx, c))
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && conn.bad {
		err = net.ErrClosed
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	conn.session = w.Conn
	return conn, nil
}

type connection struct {
	protocol
	raw, session net.Conn
	idleSince    time.Time
	stop         func() bool
	bad          bool
}

func (c *connection) Close() error {
	if c.bad {
		return c.raw.Close()
	}
	c.raw.SetWriteDeadline(time.Now().Add(time.Second))
	c.quit()
	return c.session.Close()
}

func (c *connection) IsValid() bool {
	return !c.bad
}

// Probe only on checkout after an idle gap, never in the background.
// A failed probe is safe to retry; an ambiguous write is not.
func (c *connection) ResetSession(ctx context.Context) error {
	if c.bad {
		return driver.ErrBadConn
	}
	if time.Since(c.idleSince) < time.Second {
		return nil
	}
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := c.begin(probe); err != nil {
		return err
	}
	if err := c.finish(c.ping()); err != nil || c.bad {
		c.bad = true
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return driver.ErrBadConn
	}
	return nil
}

func (*connection) Begin() (driver.Tx, error) { return nil, unsupported }

// database/sql serializes access until Rows.Close. Interrupt blocked reads
// on cancellation, including during login, without racing a subsequent user.
func (c *connection) begin(ctx context.Context) error {
	if c.bad {
		return driver.ErrBadConn
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(10 * time.Second)
	}
	if err := c.raw.SetDeadline(deadline); err != nil {
		c.bad = true
		if c.session == nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return driver.ErrBadConn
	}
	c.stop = context.AfterFunc(ctx, func() { c.raw.Close() })
	return nil
}

func (c *connection) finish(err error) error {
	// Never replay a write on ambiguous failure. Only a fully consumed SQL
	// error or a normal end of results leaves the connection reusable.
	var server *ServerError
	if !c.stop() || (err != nil && !errors.As(err, &server)) || c.raw.SetDeadline(time.Time{}) != nil {
		c.bad = true
	}
	c.stop = nil
	c.idleSince = time.Now()
	return err
}

// Only fixed, read-only XDRIVE queries and statement preparation may
// be replayed on a disconnect before handing any results to the caller.
func (c *connection) readFailure(ctx context.Context, err error) error {
	c.finish(err)
	if !c.bad || ctx.Err() != nil {
		return err
	}
	var op *net.OpError
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || (errors.As(err, &op) && !op.Timeout()) {
		return driver.ErrBadConn
	}
	return err
}

func (c *connection) Prepare(q string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), q)
}

func (c *connection) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	if err := c.begin(ctx); err != nil {
		return nil, err
	}
	id, cols, err := c.prepare(q)
	if err != nil {
		return nil, c.readFailure(ctx, err)
	}
	c.finish(nil)
	if c.bad {
		return nil, driver.ErrBadConn
	}
	return &statement{connection: c, id: id, columns: []string{"value", "payload"}[:cols]}, nil
}

type statement struct {
	*connection
	id      uint32
	columns []string
}

func (s *statement) Close() error {
	if s.bad {
		return nil
	}
	if err := s.begin(context.Background()); err != nil {
		return err
	}
	return s.finish(s.closeStmt(s.id))
}

func (*statement) NumInput() int { return -1 }

func (*statement) Exec([]driver.Value) (driver.Result, error) { return nil, unsupported }

func (*statement) Query([]driver.Value) (driver.Rows, error) { return nil, unsupported }

func (s *statement) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if len(s.columns) != 0 {
		return nil, unsupported
	}
	if err := s.begin(ctx); err != nil {
		return nil, err
	}
	return driver.ResultNoRows, s.finish(s.execute(s.id, args, 0))
}

func (s *statement) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	// Never put a no-result write on the retryable read path.
	if len(s.columns) == 0 {
		return nil, unsupported
	}
	if err := s.begin(ctx); err != nil {
		return nil, err
	}
	if err := s.execute(s.id, args, len(s.columns)); err != nil {
		return nil, s.readFailure(ctx, err)
	}
	return &rows{statement: s}, nil
}

type rows struct {
	*statement
	done bool
}

func (r *rows) Columns() []string { return r.columns }

func (r *rows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	err := r.next(dest)
	if err == nil {
		return nil
	}
	r.done = true
	if err == io.EOF {
		r.finish(nil)
		return io.EOF
	}
	return r.finish(err)
}

func (r *rows) Close() error {
	if r.done {
		return nil
	}
	// QueryRow closes after the first row. Consume the end marker before reuse.
	var scratch [2]driver.Value
	err := r.Next(scratch[:len(r.columns)])
	if err == io.EOF {
		return nil
	}
	if err == nil {
		// An early close is valid, but unread rows preclude reuse.
		r.done, r.bad = true, true
		r.stop()
		r.stop = nil
		return nil
	}
	return err
}
