package multiplex

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/vless"
)

type captureWriter struct{ ch chan buf.MultiBuffer }

func (w *captureWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.ch <- mb
	return nil
}

func TestZeroDatagramWireCopy(t *testing.T) {
	raw := buf.MultiBuffer{nil, buf.New(), buf.FromBytes([]byte("a"))}
	target := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	raw[1].UDP = &target
	raw[2].UDP = &target
	if got := flowBytes(raw); got != 3 {
		t.Fatalf("flowBytes = %d, want 3", got)
	}
	raw = prune(raw)
	if len(raw) != 2 || flowBytes(raw) != 2 {
		t.Fatalf("prune kept %d buffers, bytes %d", len(raw), flowBytes(raw))
	}
	s := &Session{ID: 1, target: target, first: true}
	frames, err := s.encodeBatch(&raw)
	if err != nil {
		t.Fatal(err)
	}
	var wire []byte
	for _, b := range frames {
		wire = append(wire, b.Bytes()...)
	}
	buf.ReleaseMulti(frames)

	r := bytes.NewReader(wire)
	var got []string
	for r.Len() > 0 {
		var meta FrameMetadata
		if err := meta.Unmarshal(r, false); err != nil {
			t.Fatal(err)
		}
		if meta.Target != target || !meta.Option.Has(OptionData) {
			t.Fatalf("unexpected metadata %+v", meta)
		}
		var size [2]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(r, payload); err != nil {
			t.Fatal(err)
		}
		got = append(got, string(payload))
	}
	if len(got) != 2 || got[0] != "" || got[1] != "a" {
		t.Fatalf("payloads = %q", got)
	}

	out := &captureWriter{ch: make(chan buf.MultiBuffer, 1)}
	parent := &carrier{}
	recv := &Session{target: target, phase: outputOpen, output: out, parent: parent}
	br := &buf.BufferedReader{Reader: buf.NewReader(bytes.NewReader([]byte{0, 0}))}
	if err := copyFramePayload(br, recv, target); err != nil {
		t.Fatal(err)
	}
	mb := <-out.ch
	if len(mb) != 1 || mb[0] == nil || mb[0].Len() != 0 || mb[0].UDP == nil || *mb[0].UDP != target {
		t.Fatalf("zero datagram not preserved: %+v", mb)
	}
	buf.ReleaseMulti(mb)

	x := newInboundFlow(context.Background(), [8]byte{})
	x.limit = -1
	fo := &flowOutput{x}
	if err := fo.WriteMultiBuffer(buf.MultiBuffer{nil}); err != nil {
		t.Fatal(err)
	}
	if err := fo.WriteMultiBuffer(buf.MultiBuffer{buf.New()}); err != nil {
		t.Fatal(err)
	}
	if len(x.response) != 1 || x.response[0].Len() != 0 {
		t.Fatalf("flowOutput lost zero datagram: %d", len(x.response))
	}
	buf.ReleaseMulti(x.response)
}

func TestPluxZeroResponseDatagram(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	out := &captureWriter{ch: make(chan buf.MultiBuffer, 1)}
	gid := [8]byte{1, 2, 3}
	gid2 := [8]byte{4, 5, 6}
	g := &pluxGroup{
		ctx: context.Background(), link: &buf.Link{Writer: out},
		cfg:      &vless.Plux{MaxPacketBytes: 8192},
		globalID: gid, groupID: gid2, seen: make(map[uint64]struct{}),
	}
	g.onResponse(&FrameMetadata{
		Target: target, GlobalID: gid, GroupID: gid2, PluxSeq: 1,
	}, buf.New())
	mb := <-out.ch
	if len(mb) != 1 || mb[0] == nil || mb[0].Len() != 0 || mb[0].UDP == nil || *mb[0].UDP != target {
		t.Fatalf("zero response not preserved: %+v", mb)
	}
	buf.ReleaseMulti(mb)
}

func TestAddressParserRejectsEmptyAndNil(t *testing.T) {
	if _, _, err := addrParser.ReadAddressPort(nil, bytes.NewReader([]byte{2, 0, 0, 53})); err == nil {
		t.Fatal("empty domain accepted")
	}
	b := buf.New()
	defer b.Release()
	if err := addrParser.WriteAddressPort(b, nil, 53); err == nil {
		t.Fatal("nil address encoded")
	}
	if err := addrParser.WriteAddressPort(b, net.DomainAddress(""), 53); err == nil {
		t.Fatal("empty domain encoded")
	}
}

func TestPluxDestValidation(t *testing.T) {
	udp := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	unknown := udp
	unknown.Network = net.Network_Unknown
	tests := []struct {
		name string
		d    net.Destination
		ok   bool
	}{
		{"udp", udp, true},
		{"unknown-normalized", unknown, true},
		{"domain", net.UDPDestination(net.DomainAddress("example.com"), 53), true},
		{"tcp", net.TCPDestination(net.ParseAddress("8.8.8.8"), 53), false},
		{"nil-address", net.UDPDestination(nil, 53), false},
		{"zero-port", net.UDPDestination(net.ParseAddress("8.8.8.8"), 0), false},
		{"empty-domain", net.UDPDestination(net.DomainAddress(""), 53), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := pluxDest(tc.d, nil)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if ok && tc.name == "unknown-normalized" && got.Network != net.Network_UDP {
				t.Fatalf("network = %v", got.Network)
			}
		})
	}
	if _, err := encodePluxFrame(SessionStatusPlux, net.UDPDestination(nil, 53), [8]byte{}, [8]byte{1}, 1, nil); err == nil {
		t.Fatal("encoded nil target")
	}
}

func TestPluxInvalidTargetsDropped(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	bad := func(network net.Network) *buf.Buffer {
		b := buf.New()
		b.UDP = &net.Destination{Network: network, Address: target.Address, Port: target.Port}
		return b
	}
	inputs := func() buf.MultiBuffer {
		over := buf.NewWithSize(vless.MaxPluxPacketBytes + 1)
		if _, err := over.Write(make([]byte, vless.MaxPluxPacketBytes+1)); err != nil {
			t.Fatal(err)
		}
		nilAddr := buf.New()
		nilAddr.UDP = &net.Destination{Network: net.Network_UDP, Port: 53}
		zeroPort := buf.New()
		zeroPort.UDP = &net.Destination{Network: net.Network_UDP, Address: target.Address}
		return buf.MultiBuffer{nil, bad(net.Network_TCP), nilAddr, zeroPort, over, buf.New()}
	}

	cfg := &vless.Plux{MaxPacketBytes: 64}
	pc := &pluxClient{cfg: cfg}
	car := &pluxCarrier{queue: make(chan pluxFrame, 8)}
	pc.carriers = []*pluxCarrier{car}
	g := &pluxGroup{pc: pc, ctx: context.Background(), cfg: cfg, target: target}
	g.sendMultiBuffer(inputs())
	if g.seq.Load() != 1 || len(car.queue) != 1 {
		t.Fatalf("client accepted invalid target: seq=%d queue=%d", g.seq.Load(), len(car.queue))
	}
	f := <-car.queue
	r := bytes.NewReader(f.data)
	var meta FrameMetadata
	if err := meta.Unmarshal(r, false); err != nil {
		t.Fatal(err)
	}
	size, err := serial.ReadUint16(r)
	if err != nil || size != 0 || r.Len() != 0 || meta.Target != target {
		t.Fatalf("client frame invalid: meta=%+v size=%d err=%v", meta, size, err)
	}

	sg := &pluxServerGroup{target: target, members: make(map[*ServerWorker]*pluxMember)}
	w := &ServerWorker{}
	m := &pluxMember{g: sg, queue: make(chan []byte, 8)}
	sg.members[w] = m
	out := &pluxOutput{sg}
	if err := out.WriteMultiBuffer(inputs()); err != nil {
		t.Fatal(err)
	}
	if sg.seq.Load() != 1 || len(m.queue) != 1 {
		t.Fatalf("server accepted invalid target: seq=%d queue=%d", sg.seq.Load(), len(m.queue))
	}
	frame := <-m.queue
	r = bytes.NewReader(frame)
	meta = FrameMetadata{}
	if err := meta.Unmarshal(r, false); err != nil {
		t.Fatal(err)
	}
	size, err = serial.ReadUint16(r)
	if err != nil || size != 0 || r.Len() != 0 || meta.Target != target {
		t.Fatalf("server frame invalid: meta=%+v size=%d err=%v", meta, size, err)
	}
}

func TestPluxAddGroupRetryAndLimits(t *testing.T) {
	ctx := context.Background()
	p := &pluxClient{ctx: ctx, groups: make(map[[8]byte]*pluxGroup)}
	id := [8]byte{1}
	a := &pluxGroup{groupID: id}
	if ok, retry := p.addGroup(a); !ok || retry {
		t.Fatalf("first add = %v, %v", ok, retry)
	}
	if ok, retry := p.addGroup(&pluxGroup{groupID: id}); ok || !retry || p.groups[id] != a {
		t.Fatal("collision did not request retry")
	}
	full := &pluxClient{ctx: ctx, groups: make(map[[8]byte]*pluxGroup)}
	for i := 0; i < pluxMaxClientGroups; i++ {
		var k [8]byte
		binary.BigEndian.PutUint32(k[:], uint32(i+1))
		full.groups[k] = &pluxGroup{}
	}
	if ok, retry := full.addGroup(&pluxGroup{groupID: [8]byte{0xff}}); ok || retry {
		t.Fatal("full group table accepted another group")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	closed := &pluxClient{ctx: cctx, groups: make(map[[8]byte]*pluxGroup)}
	if ok, retry := closed.addGroup(&pluxGroup{groupID: id}); ok || retry {
		t.Fatal("canceled client accepted a group")
	}
}

type failWriter struct {
	err   error
	calls int
}

func (w *failWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.calls++
	buf.ReleaseMulti(mb)
	return w.err
}

type recordWriter struct{ got [][]byte }

func (w *recordWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for _, b := range mb {
		w.got = append(w.got, append([]byte(nil), b.Bytes()...))
	}
	buf.ReleaseMulti(mb)
	return nil
}

func TestPluxCloseFramesRetained(t *testing.T) {
	c := &pluxCarrier{closeWake: make(chan struct{}, 1)}
	for i := 0; i < 100; i++ {
		c.enqueueClose([]byte{byte(i)})
	}
	if len(c.closes) != 100 {
		t.Fatalf("retained %d close frames", len(c.closes))
	}
	fw := &failWriter{err: io.ErrClosedPipe}
	err := c.writeLoop(context.Background(), &buf.Link{Writer: fw}, make(chan error, 1))
	if err == nil || fw.calls != 1 || len(c.closes) != 100 {
		t.Fatalf("failed write: err=%v calls=%d retained=%d", err, fw.calls, len(c.closes))
	}
	rw := &recordWriter{}
	rdone := make(chan error, 1)
	rdone <- io.EOF
	if err := c.writeLoop(context.Background(), &buf.Link{Writer: rw}, rdone); err != io.EOF {
		t.Fatalf("writeLoop = %v", err)
	}
	if len(c.closes) != 0 || len(rw.got) != 100 {
		t.Fatalf("replayed %d frames, retained %d", len(rw.got), len(c.closes))
	}
	for i, frame := range rw.got {
		if !bytes.Equal(frame, []byte{byte(i)}) {
			t.Fatalf("frame %d = %x", i, frame)
		}
	}
}

func TestPluxCarrierCancelUnblocks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvCh := make(chan *buf.Link, 1)
	cli := &Client{open: func(c context.Context) (context.Context, *buf.Link, error) {
		srv, link := testLinkPair()
		srvCh <- srv
		return c, link, nil
	}}
	pc := &pluxClient{c: cli, cfg: &vless.Plux{RetryIntervalMs: 50, Connections: 1, MaxPacketBytes: 8192}, ctx: ctx}
	c := &pluxCarrier{pc: pc, queue: make(chan pluxFrame, 1), closeWake: make(chan struct{}, 1)}
	done := make(chan struct{})
	go func() {
		c.run(ctx)
		close(done)
	}()
	var srv *buf.Link
	select {
	case srv = <-srvCh:
	case <-time.After(2 * time.Second):
		t.Fatal("carrier did not open a link")
	}
	t.Cleanup(func() {
		common.Interrupt(srv.Reader)
		common.Interrupt(srv.Writer)
	})
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("carrier did not stop after cancel")
	}
}

func TestFrameControlPayloadRejected(t *testing.T) {
	ctx := context.Background()
	mk := func(client bool) *carrier {
		return &carrier{client: client, ctx: ctx, sessions: map[uint16]*Session{}}
	}
	udp := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	tests := []struct {
		name string
		c    *carrier
		meta FrameMetadata
	}{
		{"switch-request", mk(false), FrameMetadata{SessionID: 1, SessionStatus: SessionStatusSwitchRequest, Option: OptionData}},
		{"switch-ack", mk(true), FrameMetadata{SessionID: 1, SessionStatus: SessionStatusSwitchAck, Option: OptionData}},
		{"switch-ready", mk(true), FrameMetadata{SessionID: 1, SessionStatus: SessionStatusSwitchReady, Option: OptionData}},
		{"switch-cancel", mk(true), FrameMetadata{SessionID: 1, SessionStatus: SessionStatusSwitchCancel, Option: OptionData}},
		{"plux-close", mk(false), FrameMetadata{SessionStatus: SessionStatusPluxClose, Option: OptionData, Target: udp}},
		{"end", mk(false), FrameMetadata{SessionID: 1, SessionStatus: SessionStatusEnd, Option: OptionData}},
		{"keepalive", mk(false), FrameMetadata{SessionStatus: SessionStatusKeepAlive, Option: OptionData}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.c.readFrame(ctx, &tc.meta, &buf.BufferedReader{Reader: buf.NewReader(bytes.NewReader(nil))}, nil)
			if err == nil {
				t.Fatal("control payload accepted")
			}
		})
	}
}

func TestServerDispatchClosesOutput(t *testing.T) {
	c := &carrier{ctx: context.Background(), sessions: map[uint16]*Session{}, ready: map[uint16]*Session{}}
	c.control = sync.NewCond(&c.RWMutex)
	x := newInboundFlow(context.Background(), [8]byte{})
	x.limit = -1
	s := &Session{parent: c, ID: 3, phase: outputOpen, target: net.TCPDestination(net.ParseAddress("1.1.1.1"), 80), flow: x, done: make(chan struct{})}
	x.binding = s
	c.sessions[s.ID] = s
	w := &ServerWorker{carrier: c, dispatch: func(context.Context, net.Destination, *buf.Link) error { return nil }}
	w.dispatchFlow(context.Background(), s.target, x, s)
	if x.responseErr != io.EOF || c.ready[s.ID] != s {
		t.Fatalf("dispatch return did not close response: err=%v ready=%v", x.responseErr, c.ready[s.ID] == s)
	}

	sink := newSwitchSink(&buf.Link{Writer: buf.Discard}, -1)
	sink.start()
	x = newInboundFlow(context.Background(), [8]byte{})
	x.limit = -1
	x.switchSink = sink
	x.switched = true
	w.dispatchFlow(context.Background(), s.target, x, s)
	select {
	case <-sink.done:
	case <-time.After(time.Second):
		t.Fatal("switch sink did not finish")
	}
	if x.switchSink != nil || x.responseErr != io.EOF {
		t.Fatalf("switch flow not closed: sink=%v err=%v", x.switchSink != nil, x.responseErr)
	}
}

func TestSwitchOpenDoneCancelsDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, cli := testLinkPair()
	t.Cleanup(func() {
		common.Interrupt(srv.Reader)
		common.Interrupt(srv.Writer)
	})
	var got context.Context
	client := &Client{openSwitch: func(c context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		got = c
		return c, cli, nil
	}}
	done := make(chan struct{})
	sw := &clientSwitch{c: client, s: &Session{}, ctx: ctx, cfg: &vless.Switch{TimeoutMs: 1000}, done: done}
	if _, err := sw.open(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Err() != nil {
		t.Fatalf("open context state: %v", got)
	}
	close(done)
	select {
	case <-got.Done():
	case <-time.After(time.Second):
		t.Fatal("session close did not cancel dedicated link context")
	}
}

func TestSwitchOpenTimeoutIgnoresDialer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, cli := testLinkPair()
	t.Cleanup(func() {
		common.Interrupt(srv.Reader)
		common.Interrupt(srv.Writer)
	})
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	client := &Client{openSwitch: func(c context.Context, token []byte, dest net.Destination) (context.Context, *buf.Link, error) {
		started <- struct{}{}
		<-release
		return c, cli, nil
	}}
	sw := &clientSwitch{c: client, s: &Session{}, ctx: ctx, cfg: &vless.Switch{TimeoutMs: 100}, done: make(chan struct{})}
	begin := time.Now()
	link, err := sw.open(make([]byte, 8))
	if err != context.DeadlineExceeded || link != nil {
		t.Fatalf("open returned %v, %v", link, err)
	}
	if elapsed := time.Since(begin); elapsed < 60*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("open took %v", elapsed)
	}
	select {
	case <-started:
	default:
		t.Fatal("dialer did not start")
	}
	readErr := make(chan error, 1)
	go func() {
		mb, err := srv.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		readErr <- err
	}()
	close(release)
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("late dedicated link was not interrupted")
		}
	case <-time.After(time.Second):
		t.Fatal("late dedicated link was not interrupted")
	}
}

func TestFrameMetadataUnmarshalResetsState(t *testing.T) {
	encode := func(meta FrameMetadata) *buf.Buffer {
		t.Helper()
		b := buf.New()
		if err := meta.WriteTo(b); err != nil {
			b.Release()
			t.Fatal(err)
		}
		b.Advance(2)
		return b
	}
	var f FrameMetadata
	ack := encode(FrameMetadata{SessionID: 1, SessionStatus: SessionStatusSwitchAck, Token: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}})
	if err := f.UnmarshalFromBuffer(ack, false); err != nil {
		ack.Release()
		t.Fatal(err)
	}
	ack.Release()
	if f.Token == ([8]byte{}) {
		t.Fatal("ack token was not decoded")
	}

	short := buf.NewWithSize(4)
	if _, err := short.Write([]byte{0, 2, 0x05, 0}); err != nil {
		short.Release()
		t.Fatal(err)
	}
	if err := f.UnmarshalFromBuffer(short, false); err != nil {
		short.Release()
		t.Fatal(err)
	}
	short.Release()
	if f.Token != ([8]byte{}) || f.PendingLimit != 0 || f.SessionID != 2 {
		t.Fatalf("switch request kept stale fields: %+v", f)
	}

	target := net.UDPDestination(net.DomainAddress("example.test"), 53)
	plux := encode(FrameMetadata{
		SessionID: 3, SessionStatus: SessionStatusPlux, Target: target,
		GlobalID: [8]byte{1}, GroupID: [8]byte{2}, PluxSeq: 99, PendingLimit: 777,
		Token: [8]byte{9},
	})
	if err := f.UnmarshalFromBuffer(plux, false); err != nil {
		plux.Release()
		t.Fatal(err)
	}
	plux.Release()
	if f.Target != target || f.GlobalID != ([8]byte{1}) || f.GroupID != ([8]byte{2}) || f.PluxSeq != 99 {
		t.Fatalf("PLUX metadata not decoded: %+v", f)
	}

	tcp := net.TCPDestination(net.DomainAddress("next.test"), 443)
	fresh := encode(FrameMetadata{SessionID: 4, SessionStatus: SessionStatusNew, Target: tcp})
	if err := f.UnmarshalFromBuffer(fresh, false); err != nil {
		fresh.Release()
		t.Fatal(err)
	}
	fresh.Release()
	if f.Target != tcp || f.GlobalID != ([8]byte{}) || f.GroupID != ([8]byte{}) ||
		f.PluxSeq != 0 || f.PendingLimit != 0 || f.Token != ([8]byte{}) || f.Inbound != nil {
		t.Fatalf("New metadata kept stale fields: %+v", f)
	}
}

func TestFrameMetadataWriteToBounds(t *testing.T) {
	meta := FrameMetadata{
		SessionID: 1, SessionStatus: SessionStatusPlux,
		Target:   net.UDPDestination(net.DomainAddress(stringsRepeat("x", 255)), 5353),
		GlobalID: [8]byte{1}, GroupID: [8]byte{2}, PluxSeq: 3,
	}
	tightBuf := func(n int32) *buf.Buffer {
		b := buf.FromBytes(make([]byte, n))
		b.Clear()
		return b
	}
	for _, size := range []int32{3, 4, 16, 256} {
		b := tightBuf(size)
		err := meta.WriteTo(b)
		if err != buf.ErrBufferFull {
			t.Fatalf("buffer size %d returned %v", size, err)
		}
	}
	full := buf.NewWithSize(pluxFrameOverhead)
	if err := meta.WriteTo(full); err != nil {
		full.Release()
		t.Fatal(err)
	}
	if full.Len() > pluxFrameOverhead {
		t.Fatalf("frame length %d exceeds overhead", full.Len())
	}
	n := full.Len()
	full.Release()
	tight := tightBuf(n)
	if err := meta.WriteTo(tight); err != nil {
		t.Fatalf("tight buffer %d failed: %v", n, err)
	}
	short := tightBuf(n - 1)
	err := meta.WriteTo(short)
	if err != buf.ErrBufferFull {
		t.Fatalf("buffer %d returned %v", n-1, err)
	}
}

func TestFrameMetadataRejectsTruncated(t *testing.T) {
	var f FrameMetadata
	for _, raw := range [][]byte{
		{0, 1, 0x06, 0},
		{0, 1, 0x09, 0, 2, 1},
		{0, 1, 0x01, 0, 1, 0, 1},
	} {
		b := buf.NewWithSize(int32(len(raw)))
		if _, err := b.Write(raw); err != nil {
			b.Release()
			t.Fatal(err)
		}
		err := f.UnmarshalFromBuffer(b, false)
		b.Release()
		if err == nil {
			t.Fatalf("truncated metadata %x accepted", raw)
		}
	}
}

func TestCarrierClosedWriteReturnsError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &carrier{ctx: ctx}
	b := buf.New()
	_, _ = b.WriteString("frame")
	c.writeMutex.Lock()
	err := c.writeAndUnlock(buf.MultiBuffer{b}, nil)
	if err != io.ErrClosedPipe {
		t.Fatalf("writeAndUnlock closed carrier = %v, want %v", err, io.ErrClosedPipe)
	}
}

func TestPluxMemberQueueByteCap(t *testing.T) {
	m := &pluxMember{queue: make(chan []byte, 4)}
	before := pluxQueuedBytes.Load()
	frame := make([]byte, pluxMemberQueueBytes)
	m.enqueue(frame)
	if got := pluxQueuedBytes.Load() - before; got != int64(len(frame)) {
		t.Fatalf("queued bytes = %d, want %d", got, len(frame))
	}
	m.enqueue(frame)
	if got := pluxQueuedBytes.Load() - before; got != int64(len(frame)) {
		t.Fatalf("member byte cap not enforced: %d", got)
	}
	got := <-m.queue
	m.take(got)
	if got := pluxQueuedBytes.Load() - before; got != 0 {
		t.Fatalf("queued bytes after take = %d", got)
	}
	m.enqueue(frame)
	m.release()
	if got := pluxQueuedBytes.Load() - before; got != 0 {
		t.Fatalf("queued bytes after release = %d", got)
	}
	m.enqueue(frame)
	if got := pluxQueuedBytes.Load() - before; got != 0 {
		t.Fatalf("closed member accepted frame: %d", got)
	}
}
