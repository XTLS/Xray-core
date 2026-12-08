//go:build darwin

package internet

import (
	"context"
	"encoding/binary"
	"errors"
	gonet "net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func TestIgnoreOutboundUDPFromInterfaceRefcount(t *testing.T) {
	undoInvalid := IgnoreOutboundUDPFromInterface(0)
	undoInvalid()
	undoNeg := IgnoreOutboundUDPFromInterface(-1)
	undoNeg()
	if hasIgnoredUDPInputInterfaces() {
		t.Fatal("invalid interface indices must not be registered")
	}

	undo1 := IgnoreOutboundUDPFromInterface(42)
	undo2 := IgnoreOutboundUDPFromInterface(42)
	undoOther := IgnoreOutboundUDPFromInterface(99)
	t.Cleanup(func() {
		undo1()
		undo2()
		undoOther()
	})

	if !isIgnoredUDPInputInterface(42) || !isIgnoredUDPInputInterface(99) {
		t.Fatal("expected registered interfaces to be ignored")
	}
	if isIgnoredUDPInputInterface(7) || isIgnoredUDPInputInterface(0) {
		t.Fatal("unexpected interface reported as ignored")
	}

	// Undo once: refcount drops from 2 to 1, still ignored.
	undo1()
	// Repeated undo must be idempotent and not decrement refcount again.
	undo1()
	if !isIgnoredUDPInputInterface(42) {
		t.Fatal("interface 42 should remain ignored while second registration is active")
	}

	undo2()
	if isIgnoredUDPInputInterface(42) {
		t.Fatal("interface 42 should no longer be ignored after all registrations are undone")
	}
	if !isIgnoredUDPInputInterface(99) {
		t.Fatal("interface 99 should still be ignored")
	}

	undoOther()
	if hasIgnoredUDPInputInterfaces() {
		t.Fatal("expected no ignored interfaces after all registrations are undone")
	}
}

func TestIgnoreOutboundUDPFromInterfaceConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			undo := IgnoreOutboundUDPFromInterface(77)
			_ = isIgnoredUDPInputInterface(77)
			undo()
			undo()
		}()
	}
	wg.Wait()
	if isIgnoredUDPInputInterface(77) {
		t.Fatal("interface 77 leaked after concurrent register/undo")
	}
}

func TestParsePktInfoIfIndex(t *testing.T) {
	makeCmsg := func(level, typ int32, data []byte) []byte {
		cmsgLen := unix.SizeofCmsghdr + len(data)
		aligned := (cmsgLen + 3) &^ 3
		buf := make([]byte, aligned)
		binary.NativeEndian.PutUint32(buf[0:4], uint32(cmsgLen))
		binary.NativeEndian.PutUint32(buf[4:8], uint32(level))
		binary.NativeEndian.PutUint32(buf[8:12], uint32(typ))
		copy(buf[unix.SizeofCmsghdr:], data)
		return buf
	}

	// IP_RECVTOS (1 byte -> padded to 16) followed by IP_PKTINFO (12 bytes).
	ipPktInfo := make([]byte, 12)
	binary.NativeEndian.PutUint32(ipPktInfo[0:4], 25)
	oobV4 := append(makeCmsg(unix.IPPROTO_IP, unix.IP_RECVTOS, []byte{0x02}),
		makeCmsg(unix.IPPROTO_IP, unix.IP_PKTINFO, ipPktInfo)...)
	if idx, ok := parsePktInfoIfIndex(oobV4); !ok || idx != 25 {
		t.Fatalf("IP_PKTINFO = (%d, %v), want (25, true)", idx, ok)
	}

	// IPV6_TCLASS (4 bytes) followed by IPV6_PKTINFO (20 bytes).
	ip6PktInfo := make([]byte, 20)
	binary.NativeEndian.PutUint32(ip6PktInfo[16:20], 31)
	oobV6 := append(makeCmsg(unix.IPPROTO_IPV6, unix.IPV6_TCLASS, []byte{0, 0, 0, 0}),
		makeCmsg(unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, ip6PktInfo)...)
	if idx, ok := parsePktInfoIfIndex(oobV6); !ok || idx != 31 {
		t.Fatalf("IPV6_PKTINFO = (%d, %v), want (31, true)", idx, ok)
	}

	// Malformed/truncated buffers must return (0, false) cleanly.
	for _, bad := range [][]byte{
		nil,
		{1, 2, 3},
		make([]byte, 12), // cmsgLen == 0
		{0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	} {
		if idx, ok := parsePktInfoIfIndex(bad); ok || idx != 0 {
			t.Fatalf("malformed oob %x -> (%d, %v), want (0, false)", bad, idx, ok)
		}
	}

	allocs := testing.AllocsPerRun(100, func() {
		idx, ok := parsePktInfoIfIndex(oobV6)
		if !ok || idx != 31 {
			t.Fatalf("unexpected result (%d, %v)", idx, ok)
		}
	})
	if allocs != 0 {
		t.Fatalf("parsePktInfoIfIndex allocated %v times per call, want 0", allocs)
	}
}

func TestFilteredUDPConnDropsIgnoredInterface(t *testing.T) {
	lo0, err := gonet.InterfaceByName("lo0")
	if err != nil {
		t.Skip(err)
	}

	cases := []struct {
		name       string
		listenNet  string
		listenAddr string
		sendNet    string
		sendIP     gonet.IP
	}{
		{
			name:       "udp4_ipv4",
			listenNet:  "udp4",
			listenAddr: "0.0.0.0:0",
			sendNet:    "udp4",
			sendIP:     gonet.IPv4(127, 0, 0, 1),
		},
		{
			name:       "udp46_ipv4",
			listenNet:  "udp",
			listenAddr: "0.0.0.0:0",
			sendNet:    "udp4",
			sendIP:     gonet.IPv4(127, 0, 0, 1),
		},
		{
			name:       "udp46_ipv6",
			listenNet:  "udp",
			listenAddr: "0.0.0.0:0",
			sendNet:    "udp6",
			sendIP:     gonet.IPv6loopback,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			undo := IgnoreOutboundUDPFromInterface(lo0.Index)
			defer undo()

			var lc gonet.ListenConfig
			rawConn, err := lc.ListenPacket(context.Background(), tc.listenNet, tc.listenAddr)
			if err != nil {
				t.Fatal(err)
			}
			pc := wrapOutboundUDPConn(rawConn)
			defer pc.Close()

			fc, ok := pc.(*filteredUDPConn)
			if !ok {
				t.Fatalf("expected *filteredUDPConn, got %T", pc)
			}
			port := fc.LocalAddr().(*gonet.UDPAddr).Port

			sender, err := gonet.DialUDP(tc.sendNet, nil, &gonet.UDPAddr{IP: tc.sendIP, Port: port})
			if err != nil {
				t.Skipf("cannot dial %s %v: %v", tc.sendNet, tc.sendIP, err)
			}
			defer sender.Close()

			buf := make([]byte, 64)

			// While lo0 is ignored, packets arriving on lo0 must be dropped across all read paths.
			send := func(msg string) {
				if _, err := sender.Write([]byte(msg)); err != nil {
					t.Fatal(err)
				}
			}
			expectTimeout := func(label string, err error) {
				t.Helper()
				var ne gonet.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					t.Fatalf("%s: expected timeout after dropping ignored packet, got %v", label, err)
				}
			}

			send("drop-readfrom")
			_ = fc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			_, addr, err := fc.ReadFrom(buf)
			expectTimeout("ReadFrom", err)
			if addr != nil {
				t.Fatalf("ReadFrom returned non-nil addr on error: %v", addr)
			}

			send("drop-read")
			_ = fc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			_, err = fc.Read(buf)
			expectTimeout("Read", err)

			send("drop-readfromaddrport")
			_ = fc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			_, _, err = fc.ReadFromUDPAddrPort(buf)
			expectTimeout("ReadFromUDPAddrPort", err)

			send("drop-readmsg-niloob")
			_ = fc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			_, _, _, _, err = fc.ReadMsgUDP(buf, nil)
			expectTimeout("ReadMsgUDP(nil oob)", err)

			send("drop-readmsg-largeoob")
			largeOOB := make([]byte, 128)
			_ = fc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			_, _, _, _, err = fc.ReadMsgUDP(buf, largeOOB)
			expectTimeout("ReadMsgUDP(large oob)", err)

			send("drop-readmsgaddrport")
			_ = fc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			_, _, _, _, err = fc.ReadMsgUDPAddrPort(buf, nil)
			expectTimeout("ReadMsgUDPAddrPort", err)

			if n, err := fc.ReadBatch(nil, 0); n != 0 || err != nil {
				t.Fatalf("ReadBatch(nil) = (%d, %v), want (0, nil)", n, err)
			}

			send("drop-readbatch-largeoob")
			batchMsgs := []ipv4.Message{{
				Buffers: [][]byte{buf},
				OOB:     make([]byte, 128),
			}}
			_ = fc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			_, err = fc.ReadBatch(batchMsgs, 0)
			expectTimeout("ReadBatch(large oob)", err)
			if batchMsgs[0].N != 0 || batchMsgs[0].NN != 0 || batchMsgs[0].Addr != nil {
				t.Fatalf("ReadBatch(large oob) leaked dropped packet fields: %+v", batchMsgs[0])
			}

			send("drop-readbatch-niloob")
			batchNilOOB := []ipv4.Message{{
				Buffers: [][]byte{buf},
			}}
			_ = fc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			_, err = fc.ReadBatch(batchNilOOB, 0)
			expectTimeout("ReadBatch(nil oob)", err)
			if batchNilOOB[0].OOB != nil || batchNilOOB[0].NN != 0 {
				t.Fatalf("ReadBatch(nil oob) corrupted caller OOB: %+v", batchNilOOB[0])
			}

			// After undoing the ignore registration, packets from lo0 must be delivered normally.
			undo()
			send("deliver-after-undo")
			_ = fc.SetReadDeadline(time.Now().Add(time.Second))
			n, from, err := fc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("ReadFrom after undo failed: %v", err)
			}
			if string(buf[:n]) != "deliver-after-undo" || from == nil {
				t.Fatalf("unexpected payload %q from %v", string(buf[:n]), from)
			}

			send("deliver-readbatch-after-undo")
			_ = fc.SetReadDeadline(time.Now().Add(time.Second))
			batchCount, err := fc.ReadBatch(batchMsgs, 0)
			if err != nil || batchCount != 1 {
				t.Fatalf("ReadBatch after undo = (%d, %v), want (1, nil)", batchCount, err)
			}
			if string(buf[:batchMsgs[0].N]) != "deliver-readbatch-after-undo" || batchMsgs[0].Addr == nil || batchMsgs[0].NN == 0 {
				t.Fatalf("ReadBatch unexpected message: payload=%q addr=%v nn=%d", string(buf[:batchMsgs[0].N]), batchMsgs[0].Addr, batchMsgs[0].NN)
			}
		})
	}
}

func TestDefaultSystemDialerDarwinTunUDP(t *testing.T) {
	lo0, err := gonet.InterfaceByName("lo0")
	if err != nil {
		t.Skip(err)
	}

	undo := IgnoreOutboundUDPFromInterface(lo0.Index)
	defer undo()

	dialer := &DefaultSystemDialer{}
	dest := net.UDPDestination(net.IPAddress(gonet.IPv4(127, 0, 0, 1)), 53)

	// Even when triggered by an IPv4 TUN inbound, outbound UDP must stay
	// dual-stack so family-changing transports (e.g. UDPHop remote IPv4->IPv6
	// hops or Full-Cone mixed-family writes) can reuse the socket for IPv6.
	tunCtx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Name:   "tun",
		Source: net.UDPDestination(net.IPAddress(gonet.IPv4(172, 18, 0, 2)), 62120),
	})
	tunConn, err := dialer.Dial(tunCtx, nil, dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tunConn.Close()

	wrapper, ok := tunConn.(*net.PacketConnWrapper)
	if !ok {
		t.Fatalf("expected *net.PacketConnWrapper, got %T", tunConn)
	}
	if _, ok := wrapper.PacketConn.(*filteredUDPConn); !ok {
		t.Fatalf("expected *filteredUDPConn, got %T", wrapper.PacketConn)
	}
	localUDP := wrapper.PacketConn.LocalAddr().(*gonet.UDPAddr)
	if localUDP.IP.To4() != nil {
		t.Fatalf("IPv4 TUN outbound UDP bound to %v, want dual-stack [::] socket", localUDP)
	}

	// Verify an IPv6 WriteTo succeeds on the socket opened for an IPv4 TUN inbound.
	if v6Peer, err := gonet.ListenUDP("udp6", &gonet.UDPAddr{IP: gonet.IPv6loopback, Port: 0}); err == nil {
		defer v6Peer.Close()
		v6Addr := v6Peer.LocalAddr().(*gonet.UDPAddr)
		if _, err := wrapper.PacketConn.WriteTo([]byte("v6-hop"), v6Addr); err != nil {
			t.Fatalf("WriteTo IPv6 destination on IPv4-TUN-initiated socket failed: %v", err)
		}
		_ = v6Peer.SetReadDeadline(time.Now().Add(time.Second))
		v6Buf := make([]byte, 32)
		n, _, err := v6Peer.ReadFromUDP(v6Buf)
		if err != nil || string(v6Buf[:n]) != "v6-hop" {
			t.Fatalf("IPv6 peer read = (%q, %v), want (\"v6-hop\", nil)", string(v6Buf[:n]), err)
		}
	}

	// Verify quic-go's OOBCapablePacketConn and batchConn interfaces remain intact
	// so QUIC reads go through filteredUDPConn.ReadBatch instead of bypassing via SyscallConn.
	type quicBatchCapable interface {
		gonet.PacketConn
		gonet.Conn
		SyscallConn() (syscall.RawConn, error)
		SetReadBuffer(int) error
		ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *gonet.UDPAddr, err error)
		WriteMsgUDP(b, oob []byte, addr *gonet.UDPAddr) (n, oobn int, err error)
		ReadBatch(ms []ipv4.Message, flags int) (int, error)
	}
	bc, ok := wrapper.PacketConn.(quicBatchCapable)
	if !ok {
		t.Fatalf("%T does not implement quic-go OOBCapablePacketConn + batchConn", wrapper.PacketConn)
	}

	// Verify both PacketConnWrapper.Read and quic-go's ReadBatch path drop packets
	// arriving on the ignored interface.
	sender, err := gonet.DialUDP("udp4", nil, &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: localUDP.Port})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err := sender.Write([]byte("self-loop-packet")); err != nil {
		t.Fatal(err)
	}
	_ = wrapper.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	buf := make([]byte, 64)
	if _, err := wrapper.Read(buf); err == nil {
		t.Fatal("wrapper.Read delivered a packet from the ignored interface")
	}

	if _, err := sender.Write([]byte("quic-batch-ignored")); err != nil {
		t.Fatal(err)
	}
	_ = wrapper.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	msgs := []ipv4.Message{{
		Buffers: [][]byte{buf},
		OOB:     make([]byte, 128),
	}}
	if _, err := bc.ReadBatch(msgs, 0); err == nil {
		t.Fatal("ReadBatch delivered a packet from the ignored interface")
	}

	// Verify ReadFromUDPAddrPort and ReadBatch deliver normally after undo.
	undo()
	if _, err := sender.Write([]byte("after-undo")); err != nil {
		t.Fatal(err)
	}
	_ = wrapper.SetReadDeadline(time.Now().Add(time.Second))
	n, ap, err := wrapper.PacketConn.(*filteredUDPConn).ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "after-undo" || !ap.IsValid() {
		t.Fatalf("ReadFromUDPAddrPort after undo = (%q, %v, %v)", string(buf[:n]), ap, err)
	}

	if _, err := sender.Write([]byte("batch-after-undo")); err != nil {
		t.Fatal(err)
	}
	_ = wrapper.SetReadDeadline(time.Now().Add(time.Second))
	batchN, err := bc.ReadBatch(msgs, 0)
	if err != nil || batchN != 1 || string(buf[:msgs[0].N]) != "batch-after-undo" {
		t.Fatalf("ReadBatch after undo = (%d, %q, %v)", batchN, string(buf[:msgs[0].N]), err)
	}
}

// TestFilteredUDPConnBreaksSelfLoop reproduces the #7589 single-socket downlink
// feedback loop using lo0 as a stand-in for utun: every packet returned by the
// outbound UDP socket is injected back to the same local port over lo0. With
// lo0 registered in IgnoreOutboundUDPFromInterface, the looped packet is
// dropped immediately instead of bouncing forever.
func TestFilteredUDPConnBreaksSelfLoop(t *testing.T) {
	lo0, err := gonet.InterfaceByName("lo0")
	if err != nil {
		t.Skip(err)
	}

	undo := IgnoreOutboundUDPFromInterface(lo0.Index)
	defer undo()

	dialer := &DefaultSystemDialer{}
	dest := net.UDPDestination(net.IPAddress(gonet.IPv4(127, 0, 0, 1)), 53)
	conn, err := dialer.Dial(context.Background(), nil, dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	wrapper := conn.(*net.PacketConnWrapper)
	port := wrapper.PacketConn.LocalAddr().(*gonet.UDPAddr).Port

	injector, err := gonet.DialUDP("udp4", nil, &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer injector.Close()

	// Simulate the initial packet written back to utun and delivered to Xray's
	// own wildcard UDP socket on the same port.
	if _, err := injector.Write([]byte("loop-trigger")); err != nil {
		t.Fatal(err)
	}

	readCount := 0
	buf := make([]byte, 64)
	_ = wrapper.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	for {
		n, _, err := wrapper.ReadFrom(buf)
		if err != nil {
			var ne gonet.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				t.Fatalf("unexpected read error: %v", err)
			}
			break
		}
		readCount++
		// If a packet were ever delivered, re-inject it just like utun would.
		_, _ = injector.Write(buf[:n])
		if readCount >= 10 {
			t.Fatalf("self-loop was not broken (bounced %d times)", readCount)
		}
	}
	if readCount != 0 {
		t.Fatalf("expected 0 packets delivered from ignored interface, got %d", readCount)
	}
}
