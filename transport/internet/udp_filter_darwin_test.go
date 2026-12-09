//go:build darwin

package internet

import (
	"context"
	"errors"
	gonet "net"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

func TestDarwinOutboundUDPFilter(t *testing.T) {
	lo0, err := gonet.InterfaceByName("lo0")
	if err != nil {
		t.Skip(err)
	}

	undo1 := IgnoreOutboundUDPFromInterface(lo0.Index)
	undo2 := IgnoreOutboundUDPFromInterface(lo0.Index)
	t.Cleanup(func() {
		undo1()
		undo2()
	})

	conn, err := (&DefaultSystemDialer{}).Dial(context.Background(), nil, net.UDPDestination(net.IPAddress(gonet.IPv4(127, 0, 0, 1)), 53), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	wrapper := conn.(*net.PacketConnWrapper)
	if _, ok := wrapper.PacketConn.(interface {
		ReadMsgUDP([]byte, []byte) (int, int, int, *gonet.UDPAddr, error)
	}); ok {
		t.Fatalf("%T should not expose ReadMsgUDP (would let quic-go bypass ReadFrom)", wrapper.PacketConn)
	}
	if _, ok := wrapper.PacketConn.(interface {
		SyscallConn() (syscall.RawConn, error)
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	}); !ok {
		t.Fatalf("%T missing SyscallConn / buffer setters", wrapper.PacketConn)
	}

	port := wrapper.PacketConn.LocalAddr().(*gonet.UDPAddr).Port
	buf := make([]byte, 64)

	// Dual-stack socket drops IPv4 and IPv6 datagrams arriving on the ignored interface.
	for _, tc := range []struct {
		network string
		ip      gonet.IP
	}{
		{"udp4", gonet.IPv4(127, 0, 0, 1)},
		{"udp6", gonet.IPv6loopback},
	} {
		sender, err := gonet.DialUDP(tc.network, nil, &gonet.UDPAddr{IP: tc.ip, Port: port})
		if err != nil {
			continue
		}
		defer sender.Close()
		if _, err := sender.Write([]byte("loop")); err != nil {
			t.Fatal(err)
		}
		_ = wrapper.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
		_, _, err = wrapper.ReadFrom(buf)
		var ne gonet.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("%s packet from ignored lo0 was not dropped: %v", tc.network, err)
		}
	}

	// Refcount: undoing the first registration (even twice) must keep lo0 ignored.
	undo1()
	undo1()
	sender, err := gonet.DialUDP("udp4", nil, &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err := sender.Write([]byte("still-ignored")); err != nil {
		t.Fatal(err)
	}
	_ = wrapper.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, _, err := wrapper.ReadFrom(buf); err == nil {
		t.Fatal("packet delivered while second ignore registration was still active")
	}

	// Dual-stack IPv6 WriteTo still works on the wrapped socket.
	if v6Peer, err := gonet.ListenUDP("udp6", &gonet.UDPAddr{IP: gonet.IPv6loopback, Port: 0}); err == nil {
		defer v6Peer.Close()
		if _, err := wrapper.PacketConn.WriteTo([]byte("v6"), v6Peer.LocalAddr()); err != nil {
			t.Fatalf("IPv6 WriteTo failed: %v", err)
		}
	}

	// Final undo restores normal delivery.
	undo2()
	if _, err := sender.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	_ = wrapper.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := wrapper.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("ReadFrom after undo = (%q, %v), want (\"ok\", nil)", string(buf[:n]), err)
	}
}
