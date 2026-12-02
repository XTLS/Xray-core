package api

import (
	"context"
	"net"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
)

// virtualOutbound hands HTTP connections from Xray routing to net/http.
type virtualOutbound struct {
	tag     string
	mu      sync.Mutex
	pending chan net.Conn
	closed  chan struct{}
}

func newVirtualOutbound(tag string) *virtualOutbound {
	return &virtualOutbound{
		tag:     tag,
		pending: make(chan net.Conn, 16),
		closed:  make(chan struct{}),
	}
}

func (o *virtualOutbound) Tag() string               { return o.tag }
func (*virtualOutbound) Start() error                { return nil }
func (*virtualOutbound) IsVirtual() bool             { return true }
func (*virtualOutbound) ProxySettings() interface{}  { return nil }
func (*virtualOutbound) SenderSettings() interface{} { return nil }
func (*virtualOutbound) Addr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func (o *virtualOutbound) Accept() (net.Conn, error) {
	select {
	case <-o.closed:
		return nil, net.ErrClosed
	case conn := <-o.pending:
		return conn, nil
	}
}

func (o *virtualOutbound) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	select {
	case <-o.closed:
		return nil
	default:
		close(o.closed)
	}
	for {
		select {
		case conn := <-o.pending:
			conn.Close()
		default:
			return nil
		}
	}
}

func (o *virtualOutbound) enqueue(conn net.Conn) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	select {
	case <-o.closed:
		return false
	default:
	}
	select {
	case o.pending <- conn:
		return true
	default:
		return false
	}
}

func (o *virtualOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	// net.Pipe gives net/http and WebSocket real deadlines even though the Xray
	// link itself does not expose net.Conn deadlines.
	httpSide, proxySide := net.Pipe()
	defer proxySide.Close()
	if !o.enqueue(httpSide) {
		httpSide.Close()
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return
	}
	defer httpSide.Close()
	defer common.Interrupt(link.Reader)
	defer common.Close(link.Writer)
	stop := context.AfterFunc(ctx, func() {
		proxySide.Close()
		common.Interrupt(link.Writer)
	})
	defer stop()
	go func() {
		// EOF on the upload side can be a TCP half-close. Keep the
		// response path open until the HTTP server finishes writing.
		if err := buf.Copy(link.Reader, buf.NewWriter(proxySide)); err != nil {
			proxySide.Close()
		}
	}()
	_ = buf.Copy(buf.NewReader(proxySide), link.Writer)
}
