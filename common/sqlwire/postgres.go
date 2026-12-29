package sqlwire

import (
	"bytes"
	"context"
	"database/sql/driver"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
)

type postgres struct {
	*wire
	serial uint32
}

var pgBE = binary.BigEndian

// Startup has no type byte. All other lengths exclude the type byte.
func pgMessage(b []byte, tag byte, body []byte) []byte {
	if tag != 0 {
		b = append(b, tag)
	}
	return append(pgBE.AppendUint32(b, uint32(len(body)+4)), body...)
}

func (p *postgres) pgSend(tag byte, body []byte) error {
	if len(body) > maxFrame-4 {
		return errProtocol
	}
	return p.send(pgMessage(nil, tag, body))
}

func (p *postgres) pgRead(limit int) (byte, []byte, error) {
	var h [5]byte
	for range 64 {
		if _, err := io.ReadFull(p.wire, h[:]); err != nil {
			return 0, nil, err
		}
		n := pgBE.Uint32(h[1:])
		if n < 4 || n > uint32(limit) || (h[0] != 'D' && n > 65536) {
			return 0, nil, errProtocol
		}
		var b []byte
		if h[0] == 'D' {
			b = p.scratch(int(n - 4))
		} else {
			b = make([]byte, n-4)
		}
		if _, err := io.ReadFull(p.wire, b); err != nil {
			return 0, nil, err
		}
		switch h[0] {
		case 'N', 'S': // NoticeResponse, ParameterStatus
			continue
		default:
			return h[0], b, nil
		}
	}
	return 0, nil, errProtocol
}

func (p *postgres) login(ctx context.Context, c *Connector) error {
	user, password, database, secure := c.User, c.Password, c.Database, c.TLS

	if database == "" || user == "" || len(user) > 4096 || len(database) > 4096 || len(password) > 65535 ||
		strings.IndexByte(user, 0) >= 0 || strings.IndexByte(database, 0) >= 0 || strings.IndexByte(password, 0) >= 0 {
		return errProtocol
	}
	if err := p.startTLS(ctx, c); err != nil {
		return err
	}
	start := "\x00\x03\x00\x00user\x00" + user + "\x00database\x00" + database + "\x00client_encoding\x00UTF8\x00\x00"
	if len(start) > 10000 {
		return errProtocol
	}
	if err := p.pgSend(0, []byte(start)); err != nil {
		return err
	}
	code, data, err := p.pgAuth()
	if err != nil {
		return err
	}
	if code != 0 {
		switch code {
		case 3:
			if secure == nil || len(data) != 0 {
				return errProtocol
			}
			err = p.pgSend('p', []byte(password+"\x00"))
		case 10:
			err = p.pgSCRAM(data, password)
		default:
			return errProtocol
		}
		if err != nil {
			return err
		}
		code, data, err = p.pgAuth()
		if err != nil {
			return err
		}
	}
	if code != 0 || len(data) != 0 {
		return errProtocol
	}
	tag, b, err := p.pgStartup()
	if err != nil {
		return err
	}
	if tag == 'K' && len(b) == 8 {
		tag, b, err = p.pgStartup()
		if err != nil {
			return err
		}
	}
	if tag != 'Z' || string(b) != "I" {
		return errProtocol
	}
	return nil
}

func (p *postgres) pgStartup() (byte, []byte, error) {
	tag, b, err := p.pgRead(65536)
	if err == nil && tag == 'E' {
		return 0, nil, pgServerError(b)
	}
	return tag, b, err
}

func (p *postgres) pgAuth() (uint32, []byte, error) {
	tag, b, err := p.pgStartup()
	if err != nil {
		return 0, nil, err
	}
	if tag != 'R' || len(b) < 4 {
		return 0, nil, errProtocol
	}
	return pgBE.Uint32(b), b[4:], nil
}

func (p *postgres) pgReady() error {
	tag, b, err := p.pgRead(65536)
	if err != nil {
		return err
	}
	if tag != 'Z' || string(b) != "I" {
		return errProtocol
	}
	return nil
}

func pgServerError(b []byte) error {
	var e ServerError
	for len(b) > 1 {
		key := b[0]
		i := bytes.IndexByte(b[1:], 0)
		if key == 0 || i < 0 {
			return errProtocol
		}
		value := b[1 : i+1]
		switch key {
		case 'C':
			if len(value) != 5 || e.Code != "" {
				return errProtocol
			}
			for _, c := range value {
				if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z') {
					return errProtocol
				}
			}
			e.Code = string(value)
		case 'n':
			if len(value) > 63 {
				return errProtocol
			}
			e.Constraint = string(value)
		}
		b = b[i+2:]
	}
	if len(b) != 1 || b[0] != 0 || e.Code == "" {
		return errProtocol
	}
	return &e
}

// Startup failures terminate the connection. Command errors, in contrast,
// must consume ReadyForQuery after Sync before the connection can be reused.
func (p *postgres) pgCommand(limit int) (byte, []byte, error) {
	tag, b, err := p.pgRead(limit)
	if tag == 'E' && err == nil {
		if err = p.pgReady(); err == nil {
			err = pgServerError(b)
		}
	}
	return tag, b, err
}

func (p *postgres) pgExpect(want byte) error {
	tag, b, err := p.pgCommand(65536)
	if err != nil {
		return err
	}

	if tag != want || len(b) != 0 {
		return errProtocol
	}
	return nil
}

const pgSync = "S\x00\x00\x00\x04"

// Describe the statement once, in the same round trip as Parse. Empty
// result sets still need a column count before database/sql calls Next.
func (p *postgres) prepare(query string) (uint32, int, error) {
	if p.serial == ^uint32(0) || len(query) > maxFrame-64 || strings.IndexByte(query, 0) >= 0 {
		return 0, 0, errProtocol
	}
	p.serial++
	name := strconv.FormatUint(uint64(p.serial), 10) + "\x00"
	b := pgMessage(nil, 'P', []byte(name+query+"\x00\x00\x00"))
	b = pgMessage(b, 'D', []byte("S"+name))
	if err := p.send(append(b, pgSync...)); err != nil {
		return 0, 0, err
	}
	if err := p.pgExpect('1'); err != nil {
		return 0, 0, err
	}
	tag, params, err := p.pgCommand(65536)
	if err != nil {
		return 0, 0, err
	}

	if tag != 't' || len(params) < 2 || len(params) != 2+4*int(pgBE.Uint16(params)) {
		return 0, 0, errProtocol
	}
	tag, fields, err := p.pgCommand(65536)
	if err != nil {
		return 0, 0, err
	}
	cols := 0
	switch tag {
	case 'n':
		if len(fields) != 0 {
			return 0, 0, errProtocol
		}
	case 'T':
		if len(fields) < 2 {
			return 0, 0, errProtocol
		}
		cols = int(pgBE.Uint16(fields))
		if cols < 1 || cols > 2 || len(fields) < 2+19*cols {
			return 0, 0, errProtocol
		}
	default:
		return 0, 0, errProtocol
	}
	return p.serial, cols, p.pgReady()
}

func (p *postgres) closeStmt(id uint32) error {
	b := pgMessage(nil, 'C', []byte("S"+strconv.FormatUint(uint64(id), 10)+"\x00"))
	if err := p.send(append(b, pgSync...)); err != nil {
		return err
	}
	if err := p.pgExpect('3'); err != nil {
		return err
	}
	return p.pgReady()
}

func (p *postgres) execute(id uint32, args []driver.NamedValue, cols int) error {
	if id == 0 || cols < 0 || cols > 2 || len(args) > 65535 {
		return errProtocol
	}
	// Bind the unnamed portal. Reserve the length and patch it before Execute.
	b := strconv.AppendUint(append(p.buf, 'B', 0, 0, 0, 0, 0), uint64(id), 10)
	b = pgBE.AppendUint16(append(b, 0), uint16(len(args)))
	for _, arg := range args {
		var format uint16
		if _, ok := arg.Value.([]byte); ok {
			format = 1
		}
		b = pgBE.AppendUint16(b, format)
	}
	b = pgBE.AppendUint16(b, uint16(len(args)))
	for _, arg := range args {
		var value []byte
		switch v := arg.Value.(type) {
		case string:
			if len(v) > maxFrame || strings.IndexByte(v, 0) >= 0 {
				return errProtocol
			}
			value = []byte(v)
		case []byte:
			value = v
		case int64:
			value = strconv.AppendInt(nil, v, 10)
		default:
			return errProtocol
		}
		if len(value) > maxFrame-len(b)-8 {
			return errProtocol
		}
		b = append(pgBE.AppendUint32(b, uint32(len(value))), value...)
	}
	b = append(b, 0, 1, 0, 1)
	pgBE.PutUint32(b[1:], uint32(len(b)-1))
	b = append(b, "E\x00\x00\x00\x09\x00\x00\x00\x00\x00"+pgSync...)
	p.retain(b)
	if err := p.send(b); err != nil {
		return err
	}
	if err := p.pgExpect('2'); err != nil {
		return err
	}
	if cols != 0 {
		return nil
	}
	return p.next(nil)
}

func (p *postgres) next(dest []driver.Value) error {
	tag, b, err := p.pgCommand(maxFrame)
	if err != nil {
		return err
	}
	switch tag {
	case 'C':
		if len(b) < 2 || bytes.IndexByte(b, 0) != len(b)-1 {
			return errProtocol
		}
		if err := p.pgReady(); err != nil {
			return err
		}
		if dest != nil {
			return io.EOF
		}
		return nil
	case 'D':
		if dest == nil || len(b) < 2 || int(pgBE.Uint16(b)) != len(dest) {
			return errProtocol
		}
		b = b[2:]
		for i := range dest {
			if len(b) < 4 {
				return errProtocol
			}
			n := pgBE.Uint32(b)
			b = b[4:]
			if n == ^uint32(0) {
				dest[i] = nil
				continue
			}
			if n > uint32(len(b)) {
				return errProtocol
			}
			dest[i] = b[:n:n]
			b = b[n:]
		}
		if len(b) != 0 {
			return errProtocol
		}
		return nil
	default:
		return errProtocol
	}
}

func (p *postgres) quit() { _ = p.pgSend('X', nil) }

// Sync outside an extended query cycle still returns ReadyForQuery.
func (p *postgres) ping() error {
	if err := p.send([]byte(pgSync)); err != nil {
		return err
	}
	return p.pgReady()
}
