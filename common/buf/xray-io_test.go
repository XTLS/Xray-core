package buf_test

import (
	"crypto/tls"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"

	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

func TestWriterCreation(t *testing.T) {
	tcpServer := tcp.Server{}
	dest, err := tcpServer.Start()
	if err != nil {
		t.Fatal("failed to start tcp server: ", err)
	}
	defer tcpServer.Close()

	conn, err := net.Dial("tcp", dest.NetAddr())
	if err != nil {
		t.Fatal("failed to dial a TCP connection: ", err)
	}
	defer conn.Close()

	{
		writer := NewWriter(conn)
		if _, ok := writer.(*BufferToBytesWriter); !ok {
			t.Fatal("writer is not a BufferToBytesWriter")
		}

		writer2 := NewWriter(writer.(io.Writer))
		if writer2 != writer {
			t.Fatal("writer is not reused")
		}
	}

	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
	})
	defer tlsConn.Close()

	{
		writer := NewWriter(tlsConn)
		if _, ok := writer.(*SequentialWriter); !ok {
			t.Fatal("writer is not a SequentialWriter")
		}
	}
}

type blockedReader struct {
	started chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (r *blockedReader) ReadMultiBuffer() (MultiBuffer, error) {
	close(r.started)
	<-r.closed
	return nil, io.EOF
}

func (r *blockedReader) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

func TestTimeoutWrapperReaderInterrupt(t *testing.T) {
	for _, layers := range []int{1, 2} {
		raw := &blockedReader{started: make(chan struct{}), closed: make(chan struct{})}
		var reader Reader = raw
		for i := 0; i < layers; i++ {
			reader = &TimeoutWrapperReader{Reader: reader}
		}
		done := make(chan struct{})
		go func() {
			reader.ReadMultiBuffer()
			close(done)
		}()
		<-raw.started
		common.Interrupt(reader)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("layers=%d: Interrupt did not unblock ReadMultiBuffer", layers)
		}
	}
}
