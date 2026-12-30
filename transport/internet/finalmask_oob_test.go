//go:build linux || darwin || freebsd

package internet_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	gonet "net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"golang.org/x/net/ipv4"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/mkcp/aes128gcm"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
)

type recordedMsgWrite struct {
	b    []byte
	oob  []byte
	addr *gonet.UDPAddr
}

type queuedReadMsg struct {
	b     []byte
	oob   []byte
	flags int
	addr  *gonet.UDPAddr
	err   error
}

type mockOOBPacketConn struct {
	mu           sync.Mutex
	localAddr    *gonet.UDPAddr
	readBufSize  int
	writeBufSize int
	syscallCalls int

	readQueue  []queuedReadMsg
	batchQueue [][]queuedReadMsg
	batchErr   error

	writes     []recordedMsgWrite
	writeErrFn func(b, oob []byte, addr *gonet.UDPAddr) error
}

func newMockOOBPacketConn() *mockOOBPacketConn {
	return &mockOOBPacketConn{
		localAddr: &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 12345},
	}
}

func (m *mockOOBPacketConn) ReadFrom(p []byte) (int, gonet.Addr, error) {
	n, _, _, addr, err := m.ReadMsgUDP(p, nil)
	return n, addr, err
}

func (m *mockOOBPacketConn) WriteTo(p []byte, addr gonet.Addr) (int, error) {
	ua, _ := addr.(*gonet.UDPAddr)
	n, _, err := m.WriteMsgUDP(p, nil, ua)
	return n, err
}

func (m *mockOOBPacketConn) Close() error                     { return nil }
func (m *mockOOBPacketConn) LocalAddr() gonet.Addr            { return m.localAddr }
func (m *mockOOBPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *mockOOBPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockOOBPacketConn) SetWriteDeadline(time.Time) error { return nil }
func (m *mockOOBPacketConn) SetReadBuffer(bytes int) error {
	m.mu.Lock()
	m.readBufSize = bytes
	m.mu.Unlock()
	return nil
}

func (m *mockOOBPacketConn) SetWriteBuffer(bytes int) error {
	m.mu.Lock()
	m.writeBufSize = bytes
	m.mu.Unlock()
	return nil
}

func (m *mockOOBPacketConn) SyscallConn() (syscall.RawConn, error) {
	m.mu.Lock()
	m.syscallCalls++
	m.mu.Unlock()
	return nil, nil
}

func (m *mockOOBPacketConn) ReadMsgUDP(b, oob []byte) (int, int, int, *gonet.UDPAddr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.readQueue) == 0 {
		return 0, 0, 0, nil, io.EOF
	}
	item := m.readQueue[0]
	m.readQueue = m.readQueue[1:]
	if item.err != nil {
		return 0, 0, 0, item.addr, item.err
	}
	n := copy(b, item.b)
	oobn := copy(oob, item.oob)
	return n, oobn, item.flags, item.addr, nil
}

func (m *mockOOBPacketConn) WriteMsgUDP(b, oob []byte, addr *gonet.UDPAddr) (int, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writeErrFn != nil {
		if err := m.writeErrFn(b, oob, addr); err != nil {
			return 0, 0, err
		}
	}
	m.writes = append(m.writes, recordedMsgWrite{
		b:    append([]byte(nil), b...),
		oob:  append([]byte(nil), oob...),
		addr: addr,
	})
	return len(b), len(oob), nil
}

func (m *mockOOBPacketConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.batchQueue) == 0 {
		if m.batchErr != nil {
			return 0, m.batchErr
		}
		return 0, io.EOF
	}
	batch := m.batchQueue[0]
	m.batchQueue = m.batchQueue[1:]
	count := min(len(ms), len(batch))
	for i := range count {
		item := batch[i]
		ms[i].N = copy(ms[i].Buffers[0], item.b)
		ms[i].NN = copy(ms[i].OOB, item.oob)
		ms[i].Flags = item.flags
		ms[i].Addr = item.addr
	}
	return count, nil
}

type plainPacketConn struct {
	addr gonet.Addr
}

func (p *plainPacketConn) ReadFrom([]byte) (int, gonet.Addr, error)    { return 0, nil, io.EOF }
func (p *plainPacketConn) WriteTo(b []byte, _ gonet.Addr) (int, error) { return len(b), nil }
func (p *plainPacketConn) Close() error                                { return nil }
func (p *plainPacketConn) LocalAddr() gonet.Addr                       { return p.addr }
func (p *plainPacketConn) SetDeadline(time.Time) error                 { return nil }
func (p *plainPacketConn) SetReadDeadline(time.Time) error             { return nil }
func (p *plainPacketConn) SetWriteDeadline(time.Time) error            { return nil }

func wrapWithFinalMask(t *testing.T, raw net.PacketConn, masks ...internet.UDPMask) net.PacketConn {
	t.Helper()
	fm := internet.NewFinalMask(nil, masks, nil)
	wrapped, err := fm.WrapUDPPacketConn(context.Background(), raw)
	if err != nil {
		t.Fatalf("WrapUDPPacketConn failed: %v", err)
	}
	return wrapped
}

func makeTestBytes(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*37 + int(seed)*13 + 7) & 0xff)
	}
	return b
}

func TestOOBInterfacePromotionAndFallback(t *testing.T) {
	t.Run("udp_conn_promoted_to_oob_and_batch", func(t *testing.T) {
		raw, err := gonet.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()

		wrapped := wrapWithFinalMask(t, raw, &salamander.Config{Password: "test-password-123"})

		if _, ok := wrapped.(quic.OOBCapablePacketConn); !ok {
			t.Fatalf("wrapped *net.UDPConn (%T) does not implement quic.OOBCapablePacketConn", wrapped)
		}
		if _, ok := wrapped.(interface{ SetWriteBuffer(int) error }); !ok {
			t.Fatalf("wrapped *net.UDPConn (%T) does not implement SetWriteBuffer", wrapped)
		}
		if _, ok := wrapped.(interface {
			ReadBatch([]ipv4.Message, int) (int, error)
		}); !ok {
			t.Fatalf("wrapped *net.UDPConn (%T) does not implement ReadBatch (required to avoid quic-go fd bypass)", wrapped)
		}
	})

	t.Run("plain_packet_conn_not_falsely_promoted", func(t *testing.T) {
		plain := &plainPacketConn{addr: &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 9999}}
		wrapped := wrapWithFinalMask(t, plain, &salamander.Config{Password: "test-password-123"})

		if _, ok := wrapped.(quic.OOBCapablePacketConn); ok {
			t.Fatalf("plain PacketConn was falsely promoted to OOBCapablePacketConn")
		}
	})

	t.Run("buffer_and_syscall_delegation", func(t *testing.T) {
		mock := newMockOOBPacketConn()
		wrapped := wrapWithFinalMask(t, mock, &salamander.Config{Password: "test-password-123"})

		oob := wrapped.(quic.OOBCapablePacketConn)
		wb := wrapped.(interface{ SetWriteBuffer(int) error })

		if err := oob.SetReadBuffer(8 << 20); err != nil {
			t.Fatalf("SetReadBuffer: %v", err)
		}
		if err := wb.SetWriteBuffer(8 << 20); err != nil {
			t.Fatalf("SetWriteBuffer: %v", err)
		}
		if _, err := oob.SyscallConn(); err != nil {
			t.Fatalf("SyscallConn: %v", err)
		}
		if mock.readBufSize != 8<<20 || mock.writeBufSize != 8<<20 || mock.syscallCalls != 1 {
			t.Fatalf("delegation mismatch: r=%d w=%d sc=%d", mock.readBufSize, mock.writeBufSize, mock.syscallCalls)
		}
	})
}

func TestOOBReadWriteMsgUDP(t *testing.T) {
	cases := []struct {
		name  string
		masks []internet.UDPMask
	}{
		{
			name:  "salamander",
			masks: []internet.UDPMask{&salamander.Config{Password: "salamander-pass"}},
		},
		{
			name: "salamander_plus_aes128gcm",
			masks: []internet.UDPMask{
				&salamander.Config{Password: "salamander-pass"},
				&aes128gcm.Config{Password: "gcm-pass"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			txMock := newMockOOBPacketConn()
			rxMock := newMockOOBPacketConn()

			txWrapped := wrapWithFinalMask(t, txMock, tc.masks...).(quic.OOBCapablePacketConn)
			rxWrapped := wrapWithFinalMask(t, rxMock, tc.masks...).(quic.OOBCapablePacketConn)

			peer := &gonet.UDPAddr{IP: gonet.IPv4(198, 51, 100, 10), Port: 44304}
			plain := makeTestBytes(1452, 42)
			oobIn := []byte{0xaa, 0xbb, 0xcc, 0xdd}

			n, oobn, err := txWrapped.WriteMsgUDP(plain, oobIn, peer)
			if err != nil {
				t.Fatalf("WriteMsgUDP failed: %v", err)
			}
			if n != len(plain) || oobn != len(oobIn) || len(txMock.writes) != 1 {
				t.Fatalf("unexpected write result: n=%d oobn=%d writes=%d", n, oobn, len(txMock.writes))
			}
			w := txMock.writes[0]
			if len(w.b) <= len(plain) || !bytes.Equal(w.oob, oobIn) {
				t.Fatalf("wire write mismatch: len=%d oob=%x", len(w.b), w.oob)
			}

			rxMock.readQueue = []queuedReadMsg{
				{b: []byte{1, 2, 3}, oob: []byte{0x00}, flags: 1, addr: peer},
				{b: w.b, oob: []byte{0x11, 0x22, 0x33}, flags: 7, addr: peer},
			}

			out := make([]byte, 1452)
			oobOut := make([]byte, 64)
			rn, roobn, flags, raddr, err := rxWrapped.ReadMsgUDP(out, oobOut)
			if err != nil {
				t.Fatalf("ReadMsgUDP failed: %v", err)
			}
			if rn != len(plain) || !bytes.Equal(out[:rn], plain) {
				t.Fatalf("ReadMsgUDP payload mismatch: got len=%d want %d", rn, len(plain))
			}
			if roobn != 3 || !bytes.Equal(oobOut[:roobn], []byte{0x11, 0x22, 0x33}) {
				t.Fatalf("ReadMsgUDP OOB mismatch: got %x", oobOut[:roobn])
			}
			if flags != 7 || raddr.String() != peer.String() {
				t.Fatalf("ReadMsgUDP meta mismatch: flags=%d addr=%v", flags, raddr)
			}
		})
	}
}

func TestOOBReadBatchInvariants(t *testing.T) {
	type batchCapable interface {
		ReadBatch([]ipv4.Message, int) (int, error)
	}

	makeWire := func(t *testing.T, masks []internet.UDPMask, plain []byte) []byte {
		t.Helper()
		tx := newMockOOBPacketConn()
		w := wrapWithFinalMask(t, tx, masks...).(quic.OOBCapablePacketConn)
		if _, _, err := w.WriteMsgUDP(plain, nil, &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 1}); err != nil {
			t.Fatal(err)
		}
		return tx.writes[0].b
	}

	t.Run("compaction_preserves_addr_oob_flags_and_1452_pmtud", func(t *testing.T) {
		masks := []internet.UDPMask{
			&salamander.Config{Password: "batch-salamander"},
			&aes128gcm.Config{Password: "batch-gcm"},
		}
		p0 := makeTestBytes(1452, 1)
		p1 := makeTestBytes(600, 2)
		p2 := makeTestBytes(1200, 3)

		w0 := makeWire(t, masks, p0)
		w1 := makeWire(t, masks, p1)
		w2 := makeWire(t, masks, p2)

		addr0 := &gonet.UDPAddr{IP: gonet.IPv4(10, 0, 0, 1), Port: 1001}
		addr1 := &gonet.UDPAddr{IP: gonet.IPv4(10, 0, 0, 2), Port: 1002}
		addr2 := &gonet.UDPAddr{IP: gonet.IPv4(10, 0, 0, 3), Port: 1003}
		badAddr := &gonet.UDPAddr{IP: gonet.IPv4(10, 0, 0, 99), Port: 9999}

		rxMock := newMockOOBPacketConn()
		rxMock.batchQueue = [][]queuedReadMsg{
			{
				{b: []byte{0x01, 0x02}, oob: []byte{0xee}, addr: badAddr},
				{b: makeTestBytes(50, 99), oob: []byte{0xff}, addr: badAddr},
			},
			{
				{b: []byte{0x05}, oob: []byte{0xde}, flags: 9, addr: badAddr},
				{b: w0, oob: []byte{0x10, 0x11}, flags: 1, addr: addr0},
				{b: makeTestBytes(40, 88), oob: []byte{0xad}, flags: 8, addr: badAddr},
				{b: w1, oob: []byte{0x20, 0x21, 0x22}, flags: 2, addr: addr1},
				{b: w2, oob: []byte{0x30}, flags: 3, addr: addr2},
				{b: []byte{}, oob: nil, flags: 0, addr: badAddr},
			},
		}

		rxWrapped := wrapWithFinalMask(t, rxMock, masks...).(batchCapable)

		ms := make([]ipv4.Message, 8)
		for i := range ms {
			ms[i].Buffers = [][]byte{make([]byte, 1452)}
			ms[i].OOB = make([]byte, 128)
		}

		n, err := rxWrapped.ReadBatch(ms, 0)
		if err != nil || n != 3 {
			t.Fatalf("ReadBatch got n=%d err=%v, want 3, nil", n, err)
		}

		wantPayloads := [][]byte{p0, p1, p2}
		wantAddrs := []*gonet.UDPAddr{addr0, addr1, addr2}
		wantOOBs := [][]byte{{0x10, 0x11}, {0x20, 0x21, 0x22}, {0x30}}
		wantFlags := []int{1, 2, 3}

		for i := range 3 {
			if ms[i].N != len(wantPayloads[i]) || !bytes.Equal(ms[i].Buffers[0][:ms[i].N], wantPayloads[i]) {
				t.Fatalf("slot %d payload mismatch: got len=%d want %d", i, ms[i].N, len(wantPayloads[i]))
			}
			if ms[i].Addr.String() != wantAddrs[i].String() {
				t.Fatalf("slot %d addr=%v, want %v", i, ms[i].Addr, wantAddrs[i])
			}
			if ms[i].NN != len(wantOOBs[i]) || !bytes.Equal(ms[i].OOB[:ms[i].NN], wantOOBs[i]) {
				t.Fatalf("slot %d oob=%x, want %x", i, ms[i].OOB[:ms[i].NN], wantOOBs[i])
			}
			if ms[i].Flags != wantFlags[i] {
				t.Fatalf("slot %d flags=%d, want %d", i, ms[i].Flags, wantFlags[i])
			}
		}
	})

	t.Run("error_propagation_and_dynamic_batch_growth", func(t *testing.T) {
		masks := []internet.UDPMask{&salamander.Config{Password: "grow-pass"}}
		rxMock := newMockOOBPacketConn()
		wantErr := errors.New("socket closed")
		rxMock.batchErr = wantErr

		batch2 := []queuedReadMsg{
			{b: makeWire(t, masks, makeTestBytes(100, 1)), addr: &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 1}},
			{b: makeWire(t, masks, makeTestBytes(100, 2)), addr: &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 2}},
		}
		batch12 := make([]queuedReadMsg, 12)
		for i := range batch12 {
			batch12[i] = queuedReadMsg{
				b:    makeWire(t, masks, makeTestBytes(200, byte(i))),
				addr: &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 100 + i},
			}
		}
		rxMock.batchQueue = [][]queuedReadMsg{batch2, batch12}

		rxWrapped := wrapWithFinalMask(t, rxMock, masks...).(batchCapable)

		ms2 := make([]ipv4.Message, 2)
		for i := range ms2 {
			ms2[i].Buffers = [][]byte{make([]byte, 1452)}
			ms2[i].OOB = make([]byte, 64)
		}
		if n, err := rxWrapped.ReadBatch(ms2, 0); err != nil || n != 2 {
			t.Fatalf("batch2: got n=%d err=%v", n, err)
		}

		ms12 := make([]ipv4.Message, 12)
		for i := range ms12 {
			ms12[i].Buffers = [][]byte{make([]byte, 1452)}
			ms12[i].OOB = make([]byte, 64)
		}
		if n, err := rxWrapped.ReadBatch(ms12, 0); err != nil || n != 12 {
			t.Fatalf("batch12: got n=%d err=%v", n, err)
		}

		if n, err := rxWrapped.ReadBatch(ms2, 0); !errors.Is(err, wantErr) || n != 0 {
			t.Fatalf("err batch: got n=%d err=%v, want 0, %v", n, err, wantErr)
		}
	})
}

func TestOOBRealQuicTransportOverSalamander(t *testing.T) {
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

	srvConn := wrapWithFinalMask(t, srvRaw, &salamander.Config{Password: "quic-e2e-salamander-psk"})
	cliConn := wrapWithFinalMask(t, cliRaw, &salamander.Config{Password: "quic-e2e-salamander-psk"})

	srvTr := &quic.Transport{Conn: srvConn}
	defer srvTr.Close()
	cliTr := &quic.Transport{Conn: cliConn}
	defer cliTr.Close()

	ln, err := srvTr.Listen(srvTLS, &quic.Config{MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const payloadSize = 2 << 20
	wantData := makeTestBytes(payloadSize, 77)

	srvErrCh := make(chan error, 1)
	clientDone := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		qc, err := ln.Accept(ctx)
		if err != nil {
			srvErrCh <- err
			return
		}
		defer qc.CloseWithError(0, "")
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
			srvErrCh <- errors.New("stream data mismatch")
			return
		}
		_, err = st.Write([]byte("OK"))
		_ = st.Close()
		srvErrCh <- err
		<-clientDone
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	qc, err := cliTr.Dial(ctx, ln.Addr(), cliTLS, &quic.Config{MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		close(clientDone)
		t.Fatalf("quic Dial over salamander failed: %v", err)
	}
	defer qc.CloseWithError(0, "")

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
	if string(ack) != "OK" {
		t.Fatalf("unexpected ack: %q", string(ack))
	}
	if err := <-srvErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
}
