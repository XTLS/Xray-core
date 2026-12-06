package http

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	gonet "net"
	"net/http"
	"testing"
	"time"

	"github.com/apernet/quic-go/quicvarint"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type testDialer struct{}

func (testDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	return gonet.Dial("tcp", dest.NetAddr())
}

func (testDialer) DestIpAddress() net.IP { return nil }

func (testDialer) SetOutboundGateway(ctx context.Context, ob *session.Outbound) {}

func writeCapsule(w io.Writer, capsuleType uint64, body []byte) {
	w.Write(append(appendCapsuleHeader(nil, capsuleType, len(body)), body...))
}

// startConnectUDPBindServer accepts one bound UDP tunnel, echoes datagrams on
// the context they arrive on, resolves "localhost" and refuses other names.
func startConnectUDPBindServer(t *testing.T) (net.Destination, <-chan string) {
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	assigns := make(chan string, 16)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		if req.RequestURI != "/.well-known/masque/udp/%2A/%2A/" || req.Header.Get("Upgrade") != "connect-udp" ||
			req.Header.Get("Connect-UDP-Bind") != "?1" || req.Header.Get("Connect-UDP-Bind-Hostnames") != "?1" {
			assigns <- "bad request " + req.RequestURI
			return
		}
		conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n" +
			"Connect-UDP-Bind: ?1\r\nConnect-UDP-Bind-Hostnames: ?1\r\nProxy-Public-Address: \"192.0.2.1:4242\"\r\n\r\n"))
		for {
			capsuleType, err := quicvarint.Read(reader)
			if err != nil {
				return
			}
			length, err := quicvarint.Read(reader)
			if err != nil {
				return
			}
			body := make([]byte, length)
			if _, err := io.ReadFull(reader, body); err != nil {
				return
			}
			switch capsuleType {
			case capsuleTypeDatagram:
				writeCapsule(conn, capsuleTypeDatagram, body)
			case capsuleTypeCompressionAssign:
				contextID := []byte{body[0]}
				switch body[1] {
				case bindIPVersionUncompressed:
					assigns <- "uncompressed"
				case bindIPVersion4:
					address, _ := decodeBindAddress(body[1:])
					assigns <- address.NetAddr()
				case bindIPVersionHostname:
					name := string(body[3 : 3+body[2]])
					assigns <- name
					if name != "localhost" {
						writeCapsule(conn, capsuleTypeContextError, append(contextID, 0x01))
						writeCapsule(conn, capsuleTypeCompressionClose, contextID)
						continue
					}
					port := binary.BigEndian.Uint16(body[3+body[2]:])
					writeCapsule(conn, capsuleTypeContextAddress, appendBindAddress(contextID, net.UDPDestination(net.LocalHostIP, net.Port(port))))
				}
				writeCapsule(conn, 0x2a, []byte("unknown"))
				writeCapsule(conn, capsuleTypeCompressionAck, contextID)
			}
		}
	}()
	return net.TCPDestination(net.LocalHostIP, net.Port(listener.Addr().(*gonet.TCPAddr).Port)), assigns
}

func TestConnectUDPBind(t *testing.T) {
	server, assigns := startConnectUDPBindServer(t)
	client := &Client{
		server:         &protocol.ServerSpec{Destination: server},
		policyManager:  policy.DefaultManager{},
		connectUDPBind: true,
	}
	address := net.UDPDestination(net.LocalHostIP, 9)
	name := net.UDPDestination(net.DomainAddress("localhost"), 9)
	uplinkReader, uplinkWriter := pipe.New()
	downlinkReader, downlinkWriter := pipe.New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: address}})
	go client.Process(ctx, &transport.Link{Reader: uplinkReader, Writer: downlinkWriter}, testDialer{})

	pingPong := func(dest net.Destination, payload string) {
		b := buf.New()
		b.WriteString(payload)
		b.UDP = &dest
		if err := uplinkWriter.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
		mb, err := downlinkReader.ReadMultiBufferTimeout(5 * time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer buf.ReleaseMulti(mb)
		if mb.String() != payload || *mb[0].UDP != dest {
			t.Fatalf("got %q from %v, want %q from %v", mb.String(), mb[0].UDP, payload, dest)
		}
	}
	expectAssign := func(want string) {
		if got := <-assigns; got != want {
			t.Fatalf("got assign %q, want %q", got, want)
		}
	}
	pingPong(address, "first")
	expectAssign("uncompressed")
	expectAssign(address.NetAddr())
	pingPong(address, "second")
	pingPong(name, "name")
	expectAssign("localhost")

	b := buf.New()
	b.WriteString("dropped")
	b.UDP = &net.Destination{Network: net.Network_UDP, Address: net.DomainAddress("refused.example"), Port: 9}
	uplinkWriter.WriteMultiBuffer(buf.MultiBuffer{b})
	expectAssign("refused.example")
	pingPong(name, "after refusal")
}
