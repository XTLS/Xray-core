package multiplex

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
)

// Open admits a fixed-destination application connection to a configured pool.
// The context owns admission. The returned connection belongs to the caller.
func (c *Client) Open(ctx context.Context) (net.Conn, bool, error) {
	outbounds := session.OutboundsFromContext(ctx)
	if c == nil || len(outbounds) == 0 {
		return nil, false, nil
	}
	target := outbounds[len(outbounds)-1].Target
	if target.Network != net.Network_TCP && target.Network != net.Network_UDP {
		return nil, false, nil
	}
	pool, err := c.poolFor(target)
	if err != nil {
		return nil, true, err
	}
	if pool == nil {
		return nil, false, nil
	}
	replies := buf.NewInbox(context.Background(), policy.BufferPolicyFromContext(ctx).PerConnection)
	child := NewSession(ctx, &transport.Link{Writer: replies})
	if err := pool.Admit(ctx, child); err != nil {
		replies.Interrupt()
		return nil, true, err
	}
	stream := &applicationStream{
		child: child, replies: replies, reader: buf.BufferedReader{Reader: replies},
		writing: make(chan struct{}, 1),
	}
	if target.Network == net.Network_UDP {
		stream.reader.Splitter = buf.SplitFirstBytes
	}
	stream.first = time.AfterFunc(100*time.Millisecond, func() {
		if err := child.WriteMultiBuffer(nil); err != nil {
			child.CloseWithError(err)
		}
	})
	go func() {
		<-child.WaitClosed()
		stream.first.Stop()
		replies.Close()
	}()
	return stream, true, nil
}

type applicationStream struct {
	child   *Session
	replies *buf.Inbox
	first   *time.Timer
	writing chan struct{}

	readMu sync.Mutex
	reader buf.BufferedReader
}

func (s *applicationStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	return s.reader.Read(p)
}

func (s *applicationStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	closed := s.child.WaitClosed()
	select {
	case s.writing <- struct{}{}:
		defer func() { <-s.writing }()
	case <-closed:
		return 0, io.ErrClosedPipe
	}
	if s.child.target.Network == net.Network_UDP && len(p) > buf.Size {
		return 0, errors.New("multiplex datagram exceeds the packet size limit: ", len(p))
	}
	s.first.Stop()
	n := 0
	for len(p) != 0 {
		size := min(len(p), 32*1024)
		if err := s.writeBatch(p[:size], closed); err != nil {
			return n, err
		}
		n += size
		p = p[size:]
	}
	return n, nil
}

// Only an already-owned frame batch may outlive the application write. The
// shared carrier cannot interrupt a physical send for an individual child.
func (s *applicationStream) writeBatch(p []byte, closed <-chan struct{}) error {
	select {
	case <-closed:
		return io.ErrClosedPipe
	default:
	}
	batch := buf.MergeBytes(nil, p)
	written := make(chan error, 1)
	go func() {
		written <- s.child.WriteMultiBuffer(batch)
	}()
	select {
	case err := <-written:
		return err
	case <-closed:
		select {
		case err := <-written:
			return err
		default:
			return io.ErrClosedPipe
		}
	}
}

func (s *applicationStream) Close() error {
	s.first.Stop()
	s.child.CloseWithError(nil)
	s.replies.Interrupt()
	s.readMu.Lock()
	s.reader.Buffer = buf.ReleaseMulti(s.reader.Buffer)
	s.readMu.Unlock()
	return nil
}

func (*applicationStream) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (*applicationStream) RemoteAddr() net.Addr { return &net.TCPAddr{} }

// The shared carrier has no per-stream socket deadlines. Retain the deadline
// behavior previously exposed by the in-memory application connection.
func (*applicationStream) SetDeadline(time.Time) error      { return nil }
func (*applicationStream) SetReadDeadline(time.Time) error  { return nil }
func (*applicationStream) SetWriteDeadline(time.Time) error { return nil }

var _ net.Conn = (*applicationStream)(nil)
