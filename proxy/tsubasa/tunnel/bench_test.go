package tunnel

import (
	"context"
	"net"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

// BenchmarkLoopback transfers data from a server to a client over real sockets.
func BenchmarkLoopback(b *testing.B) {
	listen := func() *net.UDPConn {
		c := common.Must2(net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}))
		c.SetReadBuffer(4 << 20)
		c.SetWriteBuffer(4 << 20)
		return c
	}
	conn := listen()
	chunk := make([]byte, 64<<10)
	server := NewServer(conn, ServerConfig{Handler: func(s *Stream, _ *User, _ net.Addr) {
		for range b.N {
			if s.WriteMultiBuffer(buf.MergeBytes(nil, chunk)) != nil {
				return
			}
		}
		s.CloseWrite()
	}})
	server.AddUser(&User{Key: testKey()})
	go server.Run()
	defer server.Close()
	client := NewClient(context.Background(), ClientConfig{
		Key: testKey(), Look: encoding.LookObfs,
		Dial: func(context.Context) (net.Conn, error) {
			c, err := net.DialUDP("udp", nil, conn.LocalAddr().(*net.UDPAddr))
			if err == nil {
				c.SetReadBuffer(4 << 20)
				c.SetWriteBuffer(4 << 20)
			}
			return c, err
		},
	})
	defer client.Close()
	s := common.Must2(client.Open(context.Background(), "example.com:80"))
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	s.CloseWrite()
	for size := 0; size < b.N*len(chunk); {
		mb, err := s.ReadMultiBuffer()
		if err != nil {
			b.Fatal(err)
		}
		size += int(mb.Len())
		buf.ReleaseMulti(mb)
	}
}
