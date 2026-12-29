package sqlwire

import (
	"database/sql/driver"
	"encoding/binary"
	"io"
	"strconv"
)

type mysql struct {
	*wire
	seq byte
}

const (
	mysqlChunk   = 1<<24 - 1
	mysqlControl = 64 << 10
	mysqlArgs    = 66 // folder, directory and up to 64 names
)

var mysqlLE = binary.LittleEndian

// Sequence numbers span both directions and restart at each command.
func (m *mysql) mysqlWrite(p []byte) error {
	if len(p) > maxFrame {
		return errProtocol
	}
	for {
		n := min(len(p), mysqlChunk)
		h := [4]byte{byte(n), byte(n >> 8), byte(n >> 16), m.seq}
		m.seq++
		if err := m.send(h[:]); err != nil {
			return err
		}
		if n != 0 {
			if err := m.send(p[:n]); err != nil {
				return err
			}
		}
		if n < mysqlChunk {
			return nil
		}
		p = p[n:] // Exact multiples need an empty final packet.
	}
}

func (m *mysql) mysqlRead(limit int) ([]byte, error) {
	var p []byte
	for {
		var h [4]byte
		if _, err := io.ReadFull(m, h[:]); err != nil {
			return nil, err
		}
		n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
		if h[3] != m.seq || n > limit-len(p) {
			return nil, errProtocol
		}
		m.seq++
		if n == 0 && p == nil {
			return nil, errProtocol
		}
		if p == nil {
			size := n
			if n == mysqlChunk {
				size = limit
			}
			p = m.scratch(size)[:0]
		}
		end := len(p) + n
		if _, err := io.ReadFull(m, p[len(p):end]); err != nil {
			return nil, err
		}
		p = p[:end]
		if n < mysqlChunk {
			return p, nil
		}
	}
}

// Only command-phase ERR packets leave a reusable connection.
func (m *mysql) mysqlReply(limit int) ([]byte, error) {
	p, err := m.mysqlRead(limit)
	if err != nil || p[0] != 0xff {
		return p, err
	}
	if len(p) < 9 || p[3] != '#' {
		return nil, errProtocol
	}
	return nil, &ServerError{Code: strconv.Itoa(int(mysqlLE.Uint16(p[1:])))}
}

func mysqlLen(p []byte) (uint64, []byte, bool) {
	switch {
	case len(p) == 0:
	case p[0] < 0xfb:
		return uint64(p[0]), p[1:], true
	case p[0] == 0xfc && len(p) >= 3:
		return uint64(mysqlLE.Uint16(p[1:])), p[3:], true
	case p[0] == 0xfd && len(p) >= 4:
		return uint64(mysqlLE.Uint32(p) >> 8), p[4:], true
	case p[0] == 0xfe && len(p) >= 9:
		return mysqlLE.Uint64(p[1:]), p[9:], true
	}
	return 0, nil, false
}

func mysqlBytes(p []byte) ([]byte, []byte, bool) {
	n, rest, ok := mysqlLen(p)
	if !ok || n > uint64(len(rest)) {
		return nil, nil, false
	}
	return rest[:n:n], rest[n:], true
}

// Neither multiple results nor CLIENT_DEPRECATE_EOF is negotiated.
func mysqlEOF(p []byte) bool {
	return len(p) == 5 && p[0] == 0xfe && p[3]&8 == 0
}

func mysqlOK(p []byte) error {
	if len(p) == 0 || p[0] != 0 {
		return errProtocol
	}
	p = p[1:]
	for range 2 {
		_, rest, ok := mysqlLen(p)
		if !ok {
			return errProtocol
		}
		p = rest
	}
	if len(p) < 4 || p[0]&8 != 0 {
		return errProtocol
	}
	return nil
}

func (m *mysql) mysqlDefs(count int, rows bool) error {
	if count == 0 {
		return nil
	}
	for range count {
		p, err := m.mysqlReply(mysqlControl)
		if err != nil {
			return err
		}
		for range 6 {
			_, rest, ok := mysqlBytes(p)
			if !ok {
				return errProtocol
			}
			p = rest
		}
		if len(p) != 13 || p[0] != 12 {
			return errProtocol
		}
		if rows {
			switch p[7] {
			case 15, 249, 250, 251, 252, 253, 254: // VARCHAR, blobs, VAR_STRING, STRING
			default:
				return errProtocol
			}
		}
	}
	p, err := m.mysqlReply(mysqlControl)
	if err != nil {
		return err
	}
	if !mysqlEOF(p) {
		return errProtocol
	}
	return nil
}

func (m *mysql) prepare(query string) (uint32, int, error) {
	if len(query) >= mysqlControl {
		return 0, 0, errProtocol
	}
	m.seq = 0
	if err := m.mysqlWrite(append([]byte{0x16}, query...)); err != nil {
		return 0, 0, err
	}
	p, err := m.mysqlReply(mysqlControl)
	if err != nil {
		return 0, 0, err
	}
	if len(p) != 12 || p[0] != 0 {
		return 0, 0, errProtocol
	}
	id := mysqlLE.Uint32(p[1:])
	cols := int(mysqlLE.Uint16(p[5:]))
	params := int(mysqlLE.Uint16(p[7:]))
	if id == 0 || cols > 2 || params > mysqlArgs {
		return 0, 0, errProtocol
	}
	if err := m.mysqlDefs(params, false); err != nil {
		return 0, 0, err
	}
	if err := m.mysqlDefs(cols, false); err != nil {
		return 0, 0, err
	}
	return id, cols, nil
}

func (m *mysql) closeStmt(id uint32) error {
	m.seq = 0
	return m.mysqlWrite(mysqlLE.AppendUint32([]byte{0x19}, id))
}

func mysqlSize(n int) []byte {
	switch {
	case n < 251:
		return []byte{byte(n)}
	case n <= 0xffff:
		return mysqlLE.AppendUint16([]byte{0xfc}, uint16(n))
	case n <= mysqlChunk:
		return []byte{0xfd, byte(n), byte(n >> 8), byte(n >> 16)}
	default:
		return mysqlLE.AppendUint64([]byte{0xfe}, uint64(n))
	}
}

func (m *mysql) execute(id uint32, args []driver.NamedValue, cols int) error {
	if id == 0 || len(args) > mysqlArgs || cols < 0 || cols > 2 {
		return errProtocol
	}
	p := mysqlLE.AppendUint32(append(m.buf, 0x17), id)
	p = append(p, 0, 1, 0, 0, 0) // no cursor, iteration count 1
	if len(args) != 0 {
		p = append(p, make([]byte, (len(args)+7)/8)...)
		p = append(p, 1) // send parameter types every time
		base := len(p)
		p = append(p, make([]byte, 2*len(args))...)
		for i, arg := range args {
			var data []byte
			switch v := arg.Value.(type) {
			case int64:
				if len(p) > maxFrame-8 {
					return errProtocol
				}
				p[base+2*i] = 8
				p = mysqlLE.AppendUint64(p, uint64(v))
				continue
			case string:
				p[base+2*i] = 254 // MYSQL_TYPE_STRING
				if len(v) > maxFrame-len(p) {
					return errProtocol
				}
				data = []byte(v)
			case []byte:
				p[base+2*i] = 252 // MYSQL_TYPE_BLOB
				data = v
			default:
				return errProtocol
			}
			size := mysqlSize(len(data))
			if len(data) > maxFrame-len(p)-len(size) {
				return errProtocol
			}
			p = append(p, size...)
			p = append(p, data...)
		}
	}
	m.retain(p)
	m.seq = 0
	if err := m.mysqlWrite(p); err != nil {
		return err
	}
	p, err := m.mysqlReply(mysqlControl)
	if err != nil {
		return err
	}
	if cols == 0 {
		return mysqlOK(p)
	}
	if len(p) != 1 || int(p[0]) != cols {
		return errProtocol
	}
	return m.mysqlDefs(cols, true)
}

func (m *mysql) next(dest []driver.Value) error {
	if len(dest) < 1 || len(dest) > 2 {
		return errProtocol
	}
	p, err := m.mysqlReply(maxFrame)
	if err != nil {
		return err
	}
	if mysqlEOF(p) {
		return io.EOF
	}
	if len(p) < 2 || p[0] != 0 {
		return errProtocol
	}
	nulls := p[1]
	p = p[2:]
	for i := range dest {
		if nulls&(4<<i) != 0 {
			dest[i] = nil
			continue
		}
		value, rest, ok := mysqlBytes(p)
		if !ok {
			return errProtocol
		}
		dest[i], p = value, rest
	}
	if len(p) != 0 {
		return errProtocol
	}
	return nil
}

func (m *mysql) quit() { m.seq = 0; _ = m.mysqlWrite([]byte{1}) }

func (m *mysql) ping() error {
	m.seq = 0
	if err := m.mysqlWrite([]byte{0x0e}); err != nil {
		return err
	}
	b, err := m.mysqlReply(mysqlControl)
	if err != nil {
		return err
	}
	return mysqlOK(b)
}
