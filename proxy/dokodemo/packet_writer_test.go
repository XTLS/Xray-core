package dokodemo

import (
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

type blockingPacketConn struct {
	net.PacketConn
	writing, closed chan struct{}
	close           func()
}

func (c *blockingPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	close(c.writing)
	<-c.closed
	return 0, io.ErrClosedPipe
}

func (c *blockingPacketConn) Close() error {
	c.close()
	return nil
}

func TestPacketWriterCloseWakesBlockedWrite(t *testing.T) {
	conn := &blockingPacketConn{writing: make(chan struct{}), closed: make(chan struct{})}
	conn.close = sync.OnceFunc(func() { close(conn.closed) })
	dest := net.UDPDestination(net.LocalHostIP, 53)
	writer := NewPacketWriter(conn, &dest, 0, &net.UDPAddr{})
	written := make(chan error, 1)
	go func() { written <- writer.WriteMultiBuffer(buf.MultiBuffer{buf.New()}) }()
	<-conn.writing
	go writer.(*PacketWriter).Close()
	select {
	case <-written:
	case <-time.After(5 * time.Second):
		t.Fatal("Close() did not wake a blocked write")
	}
}
