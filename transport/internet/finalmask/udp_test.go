package finalmask_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	gonet "net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/finalmask/header/custom"
	"github.com/xtls/xray-core/transport/internet/finalmask/mkcp/aes128gcm"
	"github.com/xtls/xray-core/transport/internet/finalmask/mkcp/header"
	"github.com/xtls/xray-core/transport/internet/finalmask/mkcp/original"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	"github.com/xtls/xray-core/transport/internet/finalmask/tsudoku"
)

func mustSendRecv(
	t *testing.T,
	from net.PacketConn,
	to net.PacketConn,
	msg []byte,
) {
	t.Helper()

	go func() {
		_, err := from.WriteTo(msg, to.LocalAddr())
		if err != nil {
			t.Error(err)
		}
	}()

	buf := make([]byte, 1024)
	n, _, err := to.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}

	if n != len(msg) {
		t.Fatalf("unexpected size: %d", n)
	}

	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("unexpected data")
	}
}

type layerMask struct {
	name   string
	mask   finalmask.UDPMask
	layers int
}

type countingConn struct {
	net.Conn
	written atomic.Int64
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

func (c *countingConn) Written() int64 {
	return c.written.Load()
}

type recordedPacketWrite struct {
	payload []byte
	addr    net.Addr
}

type scriptedPacketConn struct {
	local    *net.UDPAddr
	writes   chan recordedPacketWrite
	reads    chan recordedPacketWrite
	closed   atomic.Bool
	deadline atomic.Int64
}

func newScriptedPacketConn() *scriptedPacketConn {
	return &scriptedPacketConn{
		local:  &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000},
		writes: make(chan recordedPacketWrite, 8),
		reads:  make(chan recordedPacketWrite, 8),
	}
}

func (c *scriptedPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	item, ok := <-c.reads
	if !ok {
		return 0, nil, io.EOF
	}
	copy(p, item.payload)
	return len(item.payload), item.addr, nil
}

func (c *scriptedPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	c.writes <- recordedPacketWrite{
		payload: append([]byte(nil), p...),
		addr:    addr,
	}
	return len(p), nil
}

func (c *scriptedPacketConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		close(c.reads)
	}
	return nil
}

func (c *scriptedPacketConn) LocalAddr() net.Addr { return c.local }
func (c *scriptedPacketConn) SetDeadline(t time.Time) error {
	c.deadline.Store(t.UnixNano())
	return nil
}

func (c *scriptedPacketConn) SetReadDeadline(t time.Time) error {
	c.deadline.Store(t.UnixNano())
	return nil
}

func (c *scriptedPacketConn) SetWriteDeadline(t time.Time) error {
	c.deadline.Store(t.UnixNano())
	return nil
}

func newStandaloneEchoUDPConfig() *custom.UDPStandaloneConfig {
	return &custom.UDPStandaloneConfig{
		Client: []*custom.UDPItem{
			{Packet: []byte{0xAA}},
			{Rand: 2, Save: "txid"},
		},
		Server: []*custom.UDPItem{
			{Packet: []byte{0xBB}},
			{Var: "txid"},
		},
	}
}

func newStandaloneStunLikeUDPConfig() *custom.UDPStandaloneConfig {
	return &custom.UDPStandaloneConfig{
		Client: []*custom.UDPItem{
			{Packet: []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42}},
			{Rand: 12, RandMin: 0x2A, RandMax: 0x2A, Save: "txid"},
		},
		Server: []*custom.UDPItem{
			{Packet: []byte{0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42}},
			{Var: "txid"},
			{Packet: []byte{0x00, 0x20, 0x00, 0x08, 0x00, 0x01}},
			{Rand: 2, Save: "mapped_port"},
			{Rand: 4, Save: "mapped_ip"},
		},
	}
}

func newStandaloneStunLikeUDPServerConfig() *custom.UDPStandaloneConfig {
	return &custom.UDPStandaloneConfig{
		Client: []*custom.UDPItem{
			{Packet: []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42}},
			{Rand: 12, RandMin: 0x2A, RandMax: 0x2A, Save: "txid"},
		},
		Server: []*custom.UDPItem{
			{Packet: []byte{0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42}},
			{Var: "txid"},
			{Packet: []byte{0x00, 0x20, 0x00, 0x08, 0x00, 0x01}},
			{
				Expr: &custom.Expr{
					Op: "be16",
					Args: []*custom.ExprArg{
						{
							Value: &custom.ExprArg_Expr{
								Expr: &custom.Expr{
									Op: "xor16",
									Args: []*custom.ExprArg{
										{Value: &custom.ExprArg_Metadata{Metadata: "src_port_u16"}},
										{Value: &custom.ExprArg_U64{U64: 0x2112}},
									},
								},
							},
						},
					},
				},
			},
			{
				Expr: &custom.Expr{
					Op: "be32",
					Args: []*custom.ExprArg{
						{
							Value: &custom.ExprArg_Expr{
								Expr: &custom.Expr{
									Op: "xor32",
									Args: []*custom.ExprArg{
										{Value: &custom.ExprArg_Metadata{Metadata: "src_ip4_u32"}},
										{Value: &custom.ExprArg_U64{U64: 0x2112A442}},
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

func newUDPClientServerPair(t *testing.T, cfg *custom.UDPStandaloneConfig) (net.PacketConn, net.PacketConn, net.PacketConn, net.PacketConn) {
	t.Helper()

	clientRaw, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientRaw.Close() })

	serverRaw, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverRaw.Close() })

	client, err := cfg.WrapPacketConnClient(clientRaw, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := cfg.WrapPacketConnServer(serverRaw, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	return clientRaw, serverRaw, client, server
}

func TestPacketConnReadWrite(t *testing.T) {
	cases := []layerMask{
		{
			name:   "aes128gcm",
			mask:   &aes128gcm.Config{Password: "123"},
			layers: 2,
		},
		{
			name:   "original",
			mask:   &original.Config{},
			layers: 2,
		},
		{
			name:   "dns",
			mask:   &header.Config{ID: 0, Domain: "www.baidu.com"},
			layers: 2,
		},
		{
			name:   "dtls",
			mask:   &header.Config{ID: 1},
			layers: 2,
		},
		{
			name:   "srtp",
			mask:   &header.Config{ID: 2},
			layers: 2,
		},
		{
			name:   "utp",
			mask:   &header.Config{ID: 3},
			layers: 2,
		},
		{
			name:   "wechat",
			mask:   &header.Config{ID: 4},
			layers: 2,
		},
		{
			name:   "wireguard",
			mask:   &header.Config{ID: 5},
			layers: 2,
		},
		{
			name:   "salamander",
			mask:   &salamander.Config{Password: "1234"},
			layers: 2,
		},
		{
			name:   "tsudoku",
			mask:   &tsudoku.Config{Key: []byte("tsudoku-mask")},
			layers: 1,
		},
		{
			name:   "tsudoku-padded",
			mask:   &tsudoku.Config{Key: []byte("tsudoku-mask"), PaddingRate: 0.5},
			layers: 1,
		},
		{
			name:   "tsudoku-low-entropy",
			mask:   &tsudoku.Config{Key: []byte("tsudoku-mask"), LowEntropy: true},
			layers: 1,
		},
		{
			name: "custom",
			mask: &custom.UDPConfig{
				Client: []*custom.UDPItem{
					{
						Packet: []byte{1},
					},
					{
						Rand: 1,
					},
				},
				Server: []*custom.UDPItem{
					{
						Packet: []byte{1},
					},
					{
						Rand: 1,
					},
				},
			},
			layers: 1,
		},
		{
			name:   "salamander-single",
			mask:   &salamander.Config{Password: "1234"},
			layers: 1,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mask := c.mask
			layers := c.layers
			if layers <= 0 {
				layers = 1
			}
			masks := make([]finalmask.UDPMask, 0, layers)
			for i := 0; i < layers; i++ {
				masks = append(masks, mask)
			}

			dialUDP := func(ctx context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {
				udpAddr, err := net.ResolveUDPAddr("udp", dest.NetAddr())
				if err != nil {
					return nil, nil, err
				}
				conn, err := gonet.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					return nil, nil, err
				}
				return conn, udpAddr, nil
			}
			listenPacket := func(ctx context.Context, addr net.Addr) (net.PacketConn, error) {
				return gonet.ListenPacket(addr.Network(), addr.String())
			}
			finalMask := finalmask.NewFinalMask(nil, masks, nil, nil, dialUDP, listenPacket)

			server, err := finalMask.ListenPacket(context.Background(), &net.UDPAddr{IP: net.LocalHostIP.IP()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { server.Close() })

			clientConn, err := finalMask.DialUDP(context.Background(), net.UDPDestination(net.IPAddress(server.LocalAddr().(*net.UDPAddr).IP), net.Port(server.LocalAddr().(*net.UDPAddr).Port)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { clientConn.Close() })
			client := clientConn.(*net.PacketConnWrapper).PacketConn

			_ = client.SetDeadline(time.Now().Add(time.Second))
			_ = server.SetDeadline(time.Now().Add(time.Second))

			mustSendRecv(t, client, server, []byte("client -> server"))
			mustSendRecv(t, server, client, []byte("server -> client"))

			mustSendRecv(t, client, server, []byte{})
			mustSendRecv(t, server, client, []byte{})
		})
	}
}

func TestUDPcustomStaticHeaderWireShape(t *testing.T) {
	cfg := &custom.UDPConfig{
		Client: []*custom.UDPItem{
			{Packet: []byte{0xAA, 0xBB}},
			{Rand: 2, RandMin: 0x10, RandMax: 0x20},
		},
		Server: []*custom.UDPItem{
			{Packet: []byte{0xCC}},
			{Rand: 1, RandMin: 0x30, RandMax: 0x40},
		},
	}

	clientRaw, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clientRaw.Close()

	serverRaw, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer serverRaw.Close()

	client, err := cfg.WrapPacketConnClient(clientRaw, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte("udp-custom-wire")
	if _, err := client.WriteTo(payload, serverRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 1024)
	_ = serverRaw.SetDeadline(time.Now().Add(time.Second))
	n, _, err := serverRaw.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}

	if n != len(payload)+4 {
		t.Fatalf("unexpected wire size: got=%d want=%d", n, len(payload)+4)
	}
	if !bytes.Equal(buf[:2], []byte{0xAA, 0xBB}) {
		t.Fatalf("unexpected static header prefix: %x", buf[:2])
	}
	for i, b := range buf[2:4] {
		if b < 0x10 || b > 0x20 {
			t.Fatalf("rand byte %d out of range: %x", i, b)
		}
	}
	if !bytes.Equal(buf[4:n], payload) {
		t.Fatalf("unexpected payload: %q", buf[4:n])
	}
}

func TestUDPcustomStandaloneClientSendsDetachedHandshakeBeforePayload(t *testing.T) {
	_, serverRaw, client, _ := newUDPClientServerPair(t, newStandaloneEchoUDPConfig())

	payload := []byte("standalone-payload")
	writeErr := make(chan error, 1)
	go func() {
		_, err := client.WriteTo(payload, serverRaw.LocalAddr())
		writeErr <- err
	}()

	wire := make([]byte, 128)
	_ = serverRaw.SetDeadline(time.Now().Add(time.Second))
	n, addr, err := serverRaw.ReadFrom(wire)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("unexpected handshake size: got=%d want=3", n)
	}
	if !bytes.Equal(wire[:1], []byte{0xAA}) {
		t.Fatalf("unexpected handshake prefix: %x", wire[:1])
	}
	txid := append([]byte(nil), wire[1:n]...)

	if _, err := serverRaw.WriteTo(append([]byte{0xBB}, txid...), addr); err != nil {
		t.Fatal(err)
	}

	n, _, err = serverRaw.ReadFrom(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire[:n], payload) {
		t.Fatalf("unexpected payload after handshake: %q", wire[:n])
	}

	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
}

func TestUDPcustomStandaloneServerConsumesHandshakeAndAutoResponds(t *testing.T) {
	clientRaw, _, _, server := newUDPClientServerPair(t, newStandaloneEchoUDPConfig())

	_ = clientRaw.SetDeadline(time.Now().Add(time.Second))
	_ = server.SetDeadline(time.Now().Add(time.Second))

	readPayload := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 128)
		n, _, err := server.ReadFrom(buf)
		if err != nil {
			readErr <- err
			return
		}
		readPayload <- append([]byte(nil), buf[:n]...)
	}()

	txid := []byte{0x10, 0x20}
	if _, err := clientRaw.WriteTo(append([]byte{0xAA}, txid...), server.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 128)
	n, _, err := clientRaw.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], append([]byte{0xBB}, txid...)) {
		t.Fatalf("unexpected auto-response: %x", buf[:n])
	}

	payload := []byte("server-side-standalone")
	if _, err := clientRaw.WriteTo(payload, server.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-readPayload:
		if !bytes.Equal(got, payload) {
			t.Fatalf("unexpected payload: %q", got)
		}
	case err := <-readErr:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("payload read timeout")
	}
}

func TestUDPcustomStandaloneStunLikeExchangeUsesSavedTxidAndSrcMetadata(t *testing.T) {
	clientRaw, _, _, server := newUDPClientServerPair(t, newStandaloneStunLikeUDPServerConfig())

	_ = clientRaw.SetDeadline(time.Now().Add(time.Second))
	_ = server.SetDeadline(time.Now().Add(time.Second))

	readPayload := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		n, _, err := server.ReadFrom(buf)
		if err != nil {
			readErr <- err
			return
		}
		readPayload <- append([]byte(nil), buf[:n]...)
	}()

	txid := bytes.Repeat([]byte{0x2A}, 12)
	request := append([]byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42}, txid...)
	if _, err := clientRaw.WriteTo(request, server.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 64)
	n, _, err := clientRaw.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}

	want := make([]byte, 0, 32)
	want = append(want, []byte{0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42}...)
	want = append(want, txid...)
	want = append(want, []byte{0x00, 0x20, 0x00, 0x08, 0x00, 0x01}...)

	clientAddr := clientRaw.LocalAddr().(*net.UDPAddr)
	xPort := uint16(clientAddr.Port) ^ 0x2112
	xIP := binary.BigEndian.Uint32(clientAddr.IP.To4()) ^ 0x2112A442
	want = append(want, byte(xPort>>8), byte(xPort))
	want = append(want, byte(xIP>>24), byte(xIP>>16), byte(xIP>>8), byte(xIP))

	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("unexpected stun-like response: got=%x want=%x", buf[:n], want)
	}

	payload := []byte("after-standalone-stun")
	if _, err := clientRaw.WriteTo(payload, server.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-readPayload:
		if !bytes.Equal(got, payload) {
			t.Fatalf("unexpected payload after stun exchange: %q", got)
		}
	case err := <-readErr:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("payload read timeout")
	}
}

func TestUDPcustomStandaloneClientHandshakeSurvivesConcurrentReader(t *testing.T) {
	_, serverRaw, clientMask, serverMask := newUDPClientServerPair(t, newStandaloneStunLikeUDPConfig())

	go func() {
		buf := make([]byte, 2048)
		_ = clientMask.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _, _ = clientMask.ReadFrom(buf)
	}()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := serverMask.ReadFrom(buf)
			if err != nil {
				return
			}
			if n == len([]byte("dns-payload")) && string(buf[:n]) == "dns-payload" {
				return
			}
			_ = addr
		}
	}()

	writeDone := make(chan error, 1)
	go func() {
		_, err := clientMask.WriteTo([]byte("dns-payload"), serverRaw.LocalAddr())
		writeDone <- err
	}()

	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected handshake to complete even with concurrent reader")
	}
}
