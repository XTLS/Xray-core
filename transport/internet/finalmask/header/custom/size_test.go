package custom

import (
	"net"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport/internet"
)

type lastPacketConn struct {
	net.PacketConn
	sent []int
}

func (c *lastPacketConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero} }

func (c *lastPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.sent = append(c.sent, len(p))
	return len(p), nil
}

func TestUDPDropsWhatDoesNotFit(t *testing.T) {
	config := &UDPConfig{Client: []*UDPItem{{Packet: []byte{1, 2, 3, 4}}}, Server: []*UDPItem{{Packet: []byte{1, 2, 3, 4}}}}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	for name, wrap := range map[string]func(*UDPConfig, net.PacketConn) (net.PacketConn, error){"client": NewConnClientUDP, "server": NewConnServerUDP} {
		raw := &lastPacketConn{}
		conn, err := wrap(config, raw)
		common.Must(err)
		for _, size := range []int{internet.UDPSize - 4, internet.UDPSize - 3, 6000} {
			common.Must2(conn.WriteTo(make([]byte, size), addr))
		}
		if len(raw.sent) != 1 || raw.sent[0] != internet.UDPSize {
			t.Errorf("%s: sent %v, want only %d", name, raw.sent, internet.UDPSize)
		}
	}
}

type onePacketConn struct {
	net.PacketConn
	packet []byte
}

func (c *onePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return copy(p, c.packet), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, nil
}

func TestUDPReadsNoMoreThanTheBuffer(t *testing.T) {
	items := []*UDPItem{{Packet: []byte{1, 2, 3, 4}}}
	packet := append([]byte{1, 2, 3, 4}, make([]byte, 3000)...)
	for name, wrap := range map[string]func(net.PacketConn) (net.PacketConn, error){
		"client": func(c net.PacketConn) (net.PacketConn, error) {
			return NewConnClientUDP(&UDPConfig{Client: items, Server: items}, c)
		},
		"server": func(c net.PacketConn) (net.PacketConn, error) {
			return NewConnServerUDP(&UDPConfig{Client: items, Server: items}, c)
		},
		"standalone server": func(c net.PacketConn) (net.PacketConn, error) {
			return NewConnServerUDPStandalone(&UDPStandaloneConfig{Client: items, Server: items}, c)
		},
	} {
		conn, err := wrap(&onePacketConn{packet: packet})
		common.Must(err)
		if n, _, err := conn.ReadFrom(make([]byte, 1452)); n != 1452 || err != nil {
			t.Error(name, " returned ", n, " for a buffer of 1452, ", err)
		}
	}
}
