//go:build linux

package internet_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	gonet "net"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/apernet/quic-go"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/mkcp/aes128gcm"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
)

func buildTestGSOOOB(gsoSize uint16, withPktInfo bool, withECN bool) []byte {
	var oob []byte
	if withPktInfo {
		cm := ipv4.ControlMessage{
			Src:     gonet.IPv4(127, 0, 0, 1),
			IfIndex: 1,
		}
		oob = append(oob, cm.Marshal()...)
	}
	if gsoSize > 0 {
		start := len(oob)
		oob = append(oob, make([]byte, unix.CmsgSpace(2))...)
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[start]))
		h.Level = unix.IPPROTO_UDP
		h.Type = unix.UDP_SEGMENT
		h.SetLen(unix.CmsgLen(2))
		off := start + unix.CmsgSpace(0)
		*(*uint16)(unsafe.Pointer(&oob[off])) = gsoSize
	}
	if withECN {
		start := len(oob)
		oob = append(oob, make([]byte, unix.CmsgSpace(1))...)
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[start]))
		h.Level = unix.IPPROTO_IP
		h.Type = unix.IP_TOS
		h.SetLen(unix.CmsgLen(1))
		off := start + unix.CmsgSpace(0)
		oob[off] = 0x02 // ECT(0)
	}
	return oob
}

type parsedCmsgs struct {
	hasGSO     bool
	gsoSize    uint16
	hasPktInfo bool
	pktInfo    []byte
	hasECN     bool
	ecn        byte
}

func parseTestOOB(t *testing.T, oob []byte) parsedCmsgs {
	t.Helper()
	var res parsedCmsgs
	rem := oob
	for len(rem) > 0 {
		hdr, body, next, err := unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			t.Fatalf("ParseOneSocketControlMessage failed: %v", err)
		}
		switch {
		case hdr.Level == unix.IPPROTO_UDP && hdr.Type == unix.UDP_SEGMENT:
			if len(body) != 2 {
				t.Fatalf("UDP_SEGMENT len=%d, want 2", len(body))
			}
			res.hasGSO = true
			res.gsoSize = binary.NativeEndian.Uint16(body)
		case hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_PKTINFO:
			res.hasPktInfo = true
			res.pktInfo = append([]byte(nil), body...)
		case hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_TOS:
			if len(body) != 1 {
				t.Fatalf("IP_TOS len=%d, want 1", len(body))
			}
			res.hasECN = true
			res.ecn = body[0]
		}
		rem = next
	}
	return res
}

type variableMask struct{}

func (*variableMask) HeaderConn() {}
func (*variableMask) WrapPacketConnClient(context.Context, net.PacketConn, *net.Destination, *internet.MaskDialer) (net.PacketConn, error) {
	return &variableMaskConn{}, nil
}

func (*variableMask) WrapPacketConnServer(context.Context, net.PacketConn) (net.PacketConn, error) {
	return &variableMaskConn{}, nil
}

type variableMaskConn struct {
	net.PacketConn
	calls int
}

func (*variableMaskConn) Size() int { return 4 }
func (c *variableMaskConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return len(p) - 4, nil, nil
}

func (c *variableMaskConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.calls++
	p[0], p[1], p[2], p[3] = 0xde, 0xad, 0xbe, byte(c.calls)
	if c.calls%2 == 0 {
		ext := p[:len(p)+4]
		ext[len(p)], ext[len(p)+1], ext[len(p)+2], ext[len(p)+3] = 1, 2, 3, 4
		return len(ext), nil
	}
	return len(p), nil
}

func TestLinuxGSOWriteMsgUDP_Salamander(t *testing.T) {
	txMock := newMockOOBPacketConn()
	rxMock := newMockOOBPacketConn()
	psk := "gso-salamander-test-psk"

	txWrapped := wrapWithFinalMask(t, txMock, &salamander.Config{Password: psk}).(quic.OOBCapablePacketConn)
	rxWrapped := wrapWithFinalMask(t, rxMock, &salamander.Config{Password: psk}).(quic.OOBCapablePacketConn)

	const gsoSize = 1200
	plain := makeTestBytes(gsoSize*3+500, 19)
	oobIn := buildTestGSOOOB(gsoSize, true, true)
	oobInSnap := append([]byte(nil), oobIn...)
	peer := &gonet.UDPAddr{IP: gonet.IPv4(198, 51, 100, 5), Port: 44314}

	n, oobn, err := txWrapped.WriteMsgUDP(plain, oobIn, peer)
	if err != nil {
		t.Fatalf("WriteMsgUDP GSO failed: %v", err)
	}
	if n != len(plain) || oobn != len(oobIn) {
		t.Fatalf("got n=%d oobn=%d, want %d %d", n, oobn, len(plain), len(oobIn))
	}
	if !bytes.Equal(oobIn, oobInSnap) {
		t.Fatalf("caller oob buffer was mutated in place")
	}
	if len(txMock.writes) != 1 {
		t.Fatalf("expected single GSO WriteMsgUDP call, got %d", len(txMock.writes))
	}

	w := txMock.writes[0]
	wantNewGSO := uint16(gsoSize + 8)
	wantWireLen := int(wantNewGSO)*3 + (500 + 8)
	if len(w.b) != wantWireLen {
		t.Fatalf("wire batch len=%d, want %d", len(w.b), wantWireLen)
	}

	inParsed := parseTestOOB(t, oobInSnap)
	outParsed := parseTestOOB(t, w.oob)
	if !outParsed.hasGSO || outParsed.gsoSize != wantNewGSO {
		t.Fatalf("wire UDP_SEGMENT=%d (has=%v), want %d", outParsed.gsoSize, outParsed.hasGSO, wantNewGSO)
	}
	if !outParsed.hasPktInfo || !bytes.Equal(outParsed.pktInfo, inParsed.pktInfo) {
		t.Fatalf("IP_PKTINFO not preserved across GSO rewrite")
	}
	if !outParsed.hasECN || outParsed.ecn != inParsed.ecn {
		t.Fatalf("IP_TOS/ECN not preserved across GSO rewrite: got %x want %x", outParsed.ecn, inParsed.ecn)
	}

	salts := make(map[uint64]struct{})
	for segIdx, wireOff, plainOff := 0, 0, 0; wireOff < len(w.b); segIdx++ {
		wEnd := min(wireOff+int(wantNewGSO), len(w.b))
		pEnd := min(plainOff+gsoSize, len(plain))
		segWire := w.b[wireOff:wEnd]
		segPlainWant := plain[plainOff:pEnd]

		salt := binary.LittleEndian.Uint64(segWire[:8])
		if _, dup := salts[salt]; dup {
			t.Fatalf("segment %d reused salt %x", segIdx, salt)
		}
		salts[salt] = struct{}{}

		rxMock.readQueue = []queuedReadMsg{{b: segWire, addr: peer}}
		dec := make([]byte, 1452)
		dn, _, _, _, err := rxWrapped.ReadMsgUDP(dec, nil)
		if err != nil {
			t.Fatalf("segment %d decode failed: %v", segIdx, err)
		}
		if dn != len(segPlainWant) || !bytes.Equal(dec[:dn], segPlainWant) {
			t.Fatalf("segment %d plaintext mismatch: got len=%d want %d", segIdx, dn, len(segPlainWant))
		}
		wireOff = wEnd
		plainOff = pEnd
	}
}

func TestLinuxGSOWriteMsgUDP_ChainedSalamanderAndAESGCM(t *testing.T) {
	txMock := newMockOOBPacketConn()
	rxMock := newMockOOBPacketConn()
	masks := []internet.UDPMask{
		&salamander.Config{Password: "chain-sal"},
		&aes128gcm.Config{Password: "chain-gcm"},
	}

	txWrapped := wrapWithFinalMask(t, txMock, masks...).(quic.OOBCapablePacketConn)
	rxWrapped := wrapWithFinalMask(t, rxMock, masks...).(quic.OOBCapablePacketConn)

	const gsoSize = 1200
	const overhead = 8 + 12 + 16
	plain := makeTestBytes(gsoSize*2+300, 55)
	oobIn := buildTestGSOOOB(gsoSize, true, true)
	peer := &gonet.UDPAddr{IP: gonet.IPv4(198, 51, 100, 6), Port: 44314}

	n, _, err := txWrapped.WriteMsgUDP(plain, oobIn, peer)
	if err != nil || n != len(plain) || len(txMock.writes) != 1 {
		t.Fatalf("got n=%d writes=%d err=%v", n, len(txMock.writes), err)
	}

	w := txMock.writes[0]
	wantNewGSO := uint16(gsoSize + overhead)
	parsed := parseTestOOB(t, w.oob)
	if !parsed.hasGSO || parsed.gsoSize != wantNewGSO {
		t.Fatalf("chained UDP_SEGMENT=%d, want %d", parsed.gsoSize, wantNewGSO)
	}
	if len(w.b) != int(wantNewGSO)*2+(300+overhead) {
		t.Fatalf("chained wire len=%d, want %d", len(w.b), int(wantNewGSO)*2+(300+overhead))
	}

	for wireOff, plainOff := 0, 0; wireOff < len(w.b); {
		wEnd := min(wireOff+int(wantNewGSO), len(w.b))
		pEnd := min(plainOff+gsoSize, len(plain))
		rxMock.readQueue = []queuedReadMsg{{b: w.b[wireOff:wEnd], addr: peer}}
		dec := make([]byte, 1452)
		dn, _, _, _, err := rxWrapped.ReadMsgUDP(dec, nil)
		if err != nil || dn != pEnd-plainOff || !bytes.Equal(dec[:dn], plain[plainOff:pEnd]) {
			t.Fatalf("chained segment decode failed: dn=%d err=%v", dn, err)
		}
		wireOff = wEnd
		plainOff = pEnd
	}
}

func TestLinuxGSOWriteMsgUDP_SingleSegmentNotSegmented(t *testing.T) {
	txMock := newMockOOBPacketConn()
	txWrapped := wrapWithFinalMask(t, txMock, &salamander.Config{Password: "single-seg"}).(quic.OOBCapablePacketConn)

	plain := makeTestBytes(800, 3)
	oobIn := buildTestGSOOOB(1200, true, true)
	peer := &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 5000}

	n, _, err := txWrapped.WriteMsgUDP(plain, oobIn, peer)
	if err != nil || n != len(plain) || len(txMock.writes) != 1 {
		t.Fatalf("single seg failed: n=%d writes=%d err=%v", n, len(txMock.writes), err)
	}
	if len(txMock.writes[0].b) != len(plain)+8 {
		t.Fatalf("wire len=%d, want %d", len(txMock.writes[0].b), len(plain)+8)
	}
	parsed := parseTestOOB(t, txMock.writes[0].oob)
	if parsed.hasGSO || !parsed.hasPktInfo || !parsed.hasECN {
		t.Fatalf("bad single-segment OOB: %+v", parsed)
	}
}

func TestLinuxGSOWriteMsgUDP_FallbackOnOversizedBatch(t *testing.T) {
	txMock := newMockOOBPacketConn()
	rxMock := newMockOOBPacketConn()
	masks := []internet.UDPMask{
		&salamander.Config{Password: "big-sal"},
		&aes128gcm.Config{Password: "big-gcm"},
	}
	txWrapped := wrapWithFinalMask(t, txMock, masks...).(quic.OOBCapablePacketConn)
	rxWrapped := wrapWithFinalMask(t, rxMock, masks...).(quic.OOBCapablePacketConn)

	const gsoSize = 1200
	const segs = 54
	plain := makeTestBytes(gsoSize*segs, 9)
	oobIn := buildTestGSOOOB(gsoSize, true, true)
	peer := &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 5001}

	n, _, err := txWrapped.WriteMsgUDP(plain, oobIn, peer)
	if err != nil || n != len(plain) || len(txMock.writes) != segs {
		t.Fatalf("oversized fallback failed: n=%d writes=%d err=%v", n, len(txMock.writes), err)
	}
	for i, w := range txMock.writes {
		parsed := parseTestOOB(t, w.oob)
		if parsed.hasGSO || !parsed.hasPktInfo || !parsed.hasECN {
			t.Fatalf("write %d bad OOB on fallback: %+v", i, parsed)
		}
		rxMock.readQueue = []queuedReadMsg{{b: w.b, addr: peer}}
		dec := make([]byte, 1452)
		dn, _, _, _, err := rxWrapped.ReadMsgUDP(dec, nil)
		want := plain[i*gsoSize : (i+1)*gsoSize]
		if err != nil || dn != len(want) || !bytes.Equal(dec[:dn], want) {
			t.Fatalf("fallback segment %d decode mismatch: dn=%d err=%v", i, dn, err)
		}
	}
}

func TestLinuxGSOWriteMsgUDP_FallbackOnVariableExpansionMask(t *testing.T) {
	txMock := newMockOOBPacketConn()
	txWrapped := wrapWithFinalMask(t, txMock, &variableMask{}).(quic.OOBCapablePacketConn)

	const gsoSize = 100
	plain := makeTestBytes(gsoSize*3, 11)
	oobIn := buildTestGSOOOB(gsoSize, true, true)
	peer := &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 5002}

	n, _, err := txWrapped.WriteMsgUDP(plain, oobIn, peer)
	if err != nil || n != len(plain) || len(txMock.writes) != 3 {
		t.Fatalf("variable mask fallback failed: n=%d writes=%d err=%v", n, len(txMock.writes), err)
	}
	for i, w := range txMock.writes {
		parsed := parseTestOOB(t, w.oob)
		if parsed.hasGSO || !parsed.hasPktInfo || !parsed.hasECN {
			t.Fatalf("write %d bad OOB on variable fallback: %+v", i, parsed)
		}
	}
}

func TestLinuxGSOWriteMsgUDP_PropagatesEIO(t *testing.T) {
	txMock := newMockOOBPacketConn()
	txMock.writeErrFn = func(_, _ []byte, _ *gonet.UDPAddr) error {
		return &os.SyscallError{Syscall: "sendmsg", Err: unix.EIO}
	}
	txWrapped := wrapWithFinalMask(t, txMock, &salamander.Config{Password: "eio-test"}).(quic.OOBCapablePacketConn)

	plain := makeTestBytes(2400, 1)
	oobIn := buildTestGSOOOB(1200, false, false)
	_, _, err := txWrapped.WriteMsgUDP(plain, oobIn, &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 5003})
	var serr *os.SyscallError
	if !errors.As(err, &serr) || serr.Err != unix.EIO {
		t.Fatalf("expected *os.SyscallError(EIO), got %T %v", err, err)
	}
}

func TestLinuxRealQuicTransportGSOAndReadBatch(t *testing.T) {
	c, err := cert.Generate(nil)
	if err != nil {
		t.Fatal(err)
	}
	privKey, err := x509.ParsePKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{c.Certificate}, PrivateKey: privKey}},
		NextProtos:   []string{"h3"},
	}
	cliTLS := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
	}

	srvRaw, err := gonet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()
	cliRaw, err := gonet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()

	srvConn := wrapWithFinalMask(t, srvRaw, &salamander.Config{Password: "linux-gso-e2e-psk"})
	cliConn := wrapWithFinalMask(t, cliRaw, &salamander.Config{Password: "linux-gso-e2e-psk"})

	srvTr := &quic.Transport{Conn: srvConn}
	defer srvTr.Close()
	cliTr := &quic.Transport{Conn: cliConn}
	defer cliTr.Close()

	ln, err := srvTr.Listen(srvTLS, &quic.Config{MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const payloadSize = 8 << 20
	wantData := makeTestBytes(payloadSize, 91)

	srvErrCh := make(chan error, 1)
	clientDone := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		qc, err := ln.Accept(ctx)
		if err != nil {
			srvErrCh <- err
			return
		}
		defer qc.CloseWithError(0, "")
		if !qc.ConnectionState().GSO {
			srvErrCh <- errors.New("server QUIC connection did not enable GSO")
			return
		}
		st, err := qc.AcceptStream(ctx)
		if err != nil {
			srvErrCh <- err
			return
		}
		got, err := io.ReadAll(st)
		if err != nil {
			srvErrCh <- err
			return
		}
		if !bytes.Equal(got, wantData) {
			srvErrCh <- errors.New("8 MiB stream data mismatch")
			return
		}
		_, err = st.Write([]byte("GSO_OK"))
		_ = st.Close()
		srvErrCh <- err
		<-clientDone
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	qc, err := cliTr.Dial(ctx, ln.Addr(), cliTLS, &quic.Config{MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		close(clientDone)
		t.Fatalf("quic Dial failed: %v", err)
	}
	defer qc.CloseWithError(0, "")

	if !qc.ConnectionState().GSO {
		close(clientDone)
		t.Fatalf("client QUIC connection did not enable GSO")
	}

	st, err := qc.OpenStreamSync(ctx)
	if err != nil {
		close(clientDone)
		t.Fatal(err)
	}
	if _, err := st.Write(wantData); err != nil {
		close(clientDone)
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		close(clientDone)
		t.Fatal(err)
	}
	ack := common.Must2(io.ReadAll(st))
	close(clientDone)
	if string(ack) != "GSO_OK" {
		t.Fatalf("unexpected ack: %q", string(ack))
	}
	if err := <-srvErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
}
