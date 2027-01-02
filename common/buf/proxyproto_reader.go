package buf

import (
	"io"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// proxyProtocolReader reads behind a PROXY protocol header as fast as without one. proxyproto.Conn has no SyscallConn, so
// its data was read 8 KB at a time until the end, and an upload of VLESS took more than twice the work.
//
// What proxyproto.Conn has read beyond the header is at most 4096 bytes, and one read into a Buffer (8192 bytes) takes all
// of it. After that the socket itself can be read. UnwrapRawConn relies on the same.
type proxyProtocolReader struct {
	Reader
	conn *proxyproto.Conn
	// counted is the connection with its counter, or conn.
	counted io.Reader
}

func newProxyProtocolReader(reader io.Reader) Reader {
	conn := reader
	if statConn, ok := conn.(*stat.CounterConnection); ok {
		conn = statConn.Connection
	}
	if proxied, ok := conn.(*proxyproto.Conn); ok {
		return &proxyProtocolReader{Reader: &SingleReader{Reader: reader}, conn: proxied, counted: reader}
	}
	return nil
}

func (r *proxyProtocolReader) ReadMultiBuffer() (MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if r.conn == nil || err != nil || mb.IsEmpty() {
		return mb, err
	}
	raw := r.conn.Raw()
	if statConn, ok := r.counted.(*stat.CounterConnection); ok {
		raw = &stat.CounterConnection{Connection: raw, ReadCounter: statConn.ReadCounter}
	}
	if next := newRawReader(raw); next != nil {
		r.Reader = next
	}
	r.conn, r.counted = nil, nil
	return mb, nil
}
