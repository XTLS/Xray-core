package multiplex

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/proxy/vless"
)

const (
	pluxEmptyGroupGrace  = 60 * time.Second
	pluxServerIdle       = 10 * time.Minute
	pluxKeepalivePeriod  = 30 * time.Second
	pluxDedupWindow      = 512
	pluxMemberQueueSize  = 256
	pluxMemberQueueBytes = 256 << 10
	pluxGlobalQueueBytes = 64 << 20
	pluxWriteBatch       = 64
	pluxEnqueueWait      = 10 * time.Millisecond
	pluxMaxGroups        = 4096
	pluxMaxGroupsUser    = 512
	pluxMaxClientGroups  = 4096
	pluxFlushTimeout     = time.Second
)

type pluxClient struct {
	c   *Client
	cfg *vless.Plux
	ctx context.Context

	mu       sync.Mutex
	carriers []*pluxCarrier
	groups   map[[8]byte]*pluxGroup
	cancel   context.CancelFunc
	idle     *time.Timer
}

func copyPluxConfig(config *vless.Multiplex) *vless.Plux {
	p := &vless.Plux{}
	if config != nil && config.Plux != nil {
		src := config.Plux
		p.Enabled = src.Enabled
		p.Connections = src.Connections
		p.DedupWindow = src.DedupWindow
		p.QueuePackets = src.QueuePackets
		p.IdleTimeoutMs = src.IdleTimeoutMs
		p.RetryIntervalMs = src.RetryIntervalMs
		p.MaxPacketBytes = src.MaxPacketBytes
	}
	if p.Connections == 0 {
		p.Connections = vless.DefaultPluxConnections
	}
	if p.Connections < 2 {
		p.Connections = 2
	}
	if p.Connections > vless.MaxPluxConnections {
		p.Connections = vless.MaxPluxConnections
	}
	if p.DedupWindow == 0 {
		p.DedupWindow = vless.DefaultPluxDedupWindow
	}
	if p.DedupWindow < 8 {
		p.DedupWindow = 8
	}
	if p.DedupWindow > vless.MaxPluxDedupWindow {
		p.DedupWindow = vless.MaxPluxDedupWindow
	}
	if p.QueuePackets == 0 {
		p.QueuePackets = vless.DefaultPluxQueuePackets
	}
	if p.QueuePackets < 1 {
		p.QueuePackets = 1
	}
	if p.QueuePackets > vless.MaxPluxQueuePackets {
		p.QueuePackets = vless.MaxPluxQueuePackets
	}
	if p.IdleTimeoutMs == 0 {
		p.IdleTimeoutMs = vless.DefaultPluxIdleTimeoutMs
	}
	if p.IdleTimeoutMs < 100 {
		p.IdleTimeoutMs = 100
	}
	if p.IdleTimeoutMs > vless.MaxPluxIdleTimeoutMs {
		p.IdleTimeoutMs = vless.MaxPluxIdleTimeoutMs
	}
	if p.RetryIntervalMs == 0 {
		p.RetryIntervalMs = vless.DefaultPluxRetryIntervalMs
	}
	if p.RetryIntervalMs < 50 {
		p.RetryIntervalMs = 50
	}
	if p.RetryIntervalMs > vless.MaxPluxRetryIntervalMs {
		p.RetryIntervalMs = vless.MaxPluxRetryIntervalMs
	}
	if p.MaxPacketBytes == 0 {
		p.MaxPacketBytes = vless.DefaultPluxMaxPacketBytes
	}
	if p.MaxPacketBytes < 64 {
		p.MaxPacketBytes = 64
	}
	if p.MaxPacketBytes > vless.MaxPluxPacketBytes {
		p.MaxPacketBytes = vless.MaxPluxPacketBytes
	}
	return p
}

func newPluxClient(ctx context.Context, c *Client) *pluxClient {
	p := &pluxClient{c: c, cfg: copyPluxConfig(c.config), ctx: ctx, groups: make(map[[8]byte]*pluxGroup)}
	go p.ensureCarriers()
	return p
}

type pluxFrame struct {
	g    *pluxGroup
	data []byte
}

var pluxWarm = func() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

type pluxCarrier struct {
	pc        *pluxClient
	queue     chan pluxFrame
	warm      chan struct{}
	once      sync.Once
	closeMu   sync.Mutex
	closes    [][]byte
	closeWake chan struct{}
}

type pluxGroup struct {
	pc       *pluxClient
	ctx      context.Context
	cancel   context.CancelFunc
	link     *buf.Link
	target   net.Destination
	globalID [8]byte
	groupID  [8]byte
	cfg      *vless.Plux

	seq          atomic.Uint64
	lastActivity atomic.Int64
	pending      atomic.Int64
	closing      atomic.Bool

	outMu sync.Mutex

	dedupMu sync.Mutex
	seen    []uint64
	hi      uint64

	errMu   sync.Mutex
	failErr error
}

func (g *pluxGroup) setError(err error) {
	if err == nil {
		return
	}
	g.errMu.Lock()
	if g.failErr == nil {
		g.failErr = err
	}
	g.errMu.Unlock()
}

func (g *pluxGroup) getError() error {
	g.errMu.Lock()
	defer g.errMu.Unlock()
	return g.failErr
}

func (g *pluxGroup) finish(err error) {
	g.closing.Store(true)
	g.setError(err)
	g.cancel()
}

func (g *pluxGroup) touch() {
	g.lastActivity.Store(time.Now().UnixNano())
}

func (p *pluxClient) Dispatch(ctx context.Context, link *buf.Link) (bool, error) {
	if p == nil || p.c == nil || p.c.open == nil || link == nil || link.Reader == nil || link.Writer == nil {
		return false, nil
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return false, nil
	}
	target := outbounds[len(outbounds)-1].Target
	target, ok := pluxDest(target, nil)
	if !ok {
		return false, nil
	}
	gctx, cancel := context.WithCancel(ctx)
	stopParent := context.AfterFunc(p.ctx, cancel)
	defer stopParent()
	g := &pluxGroup{
		pc: p, ctx: gctx, cancel: cancel, link: link, target: target, cfg: p.cfg,
		seen: make([]uint64, int(p.cfg.DedupWindow)),
	}
	g.globalID = xudp.GetGlobalID(ctx)
	for {
		if _, err := rand.Read(g.groupID[:]); err != nil {
			cancel()
			return true, err
		}
		if g.groupID == ([8]byte{}) {
			continue
		}
		added, retry := p.addGroup(g)
		if added {
			break
		}
		if !retry {
			cancel()
			return true, io.ErrClosedPipe
		}
	}
	g.touch()
	p.ensureCarriers()
	go g.idleLoop()

	appDone := make(chan struct{})
	go func() {
		defer close(appDone)
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			if len(mb) != 0 {
				g.sendMultiBuffer(mb)
			}
			if err != nil {
				if g.ctx.Err() == nil {
					if errors.Cause(err) != io.EOF {
						g.setError(err)
					}
				}
				return
			}
		}
	}()

	select {
	case <-gctx.Done():
	case <-appDone:
		deadline := time.Now().Add(pluxFlushTimeout)
		for g.pending.Load() > 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	g.sendClose()
	common.Interrupt(link.Reader)
	select {
	case <-appDone:
	case <-time.After(200 * time.Millisecond):
	}
	p.removeGroup(g)
	cancel()
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	return true, g.getError()
}

func (p *pluxClient) addGroup(g *pluxGroup) (bool, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil || len(p.groups) >= pluxMaxClientGroups {
		return false, false
	}
	if p.groups[g.groupID] != nil {
		return false, true
	}
	p.groups[g.groupID] = g
	return true, false
}

func (p *pluxClient) removeGroup(g *pluxGroup) {
	p.mu.Lock()
	if p.groups[g.groupID] == g {
		delete(p.groups, g.groupID)
	}
	if len(p.groups) == 0 && p.idle == nil && p.ctx.Err() == nil {
		p.idle = time.AfterFunc(time.Duration(p.cfg.IdleTimeoutMs)*time.Millisecond, p.expireCarriers)
	}
	p.mu.Unlock()
}

func (p *pluxClient) expireCarriers() {
	p.mu.Lock()
	if len(p.groups) != 0 {
		p.idle = nil
		p.mu.Unlock()
		return
	}
	p.idle = nil
	if p.cancel != nil {
		p.cancel()
		p.cancel = nil
	}
	p.carriers = nil
	p.mu.Unlock()
}

func (p *pluxClient) ensureCarriers() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil || len(p.carriers) != 0 {
		return
	}
	if p.idle != nil {
		p.idle.Stop()
		p.idle = nil
	}
	cctx, cancel := context.WithCancel(p.ctx)
	p.cancel = cancel
	for i := 0; i < int(p.cfg.Connections); i++ {
		carrier := &pluxCarrier{
			pc:        p,
			queue:     make(chan pluxFrame, int(p.cfg.QueuePackets)),
			closeWake: make(chan struct{}, 1),
			warm:      make(chan struct{}),
		}
		p.carriers = append(p.carriers, carrier)
		go carrier.run(cctx)
	}
}

func (p *pluxClient) carrierList() []*pluxCarrier {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*pluxCarrier(nil), p.carriers...)
}

func (p *pluxClient) group(id [8]byte) *pluxGroup {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.groups[id]
}

func (g *pluxGroup) sendMultiBuffer(mb buf.MultiBuffer) {
	defer buf.ReleaseMulti(mb)
	if g.closing.Load() || g.ctx.Err() != nil {
		return
	}
	for _, b := range mb {
		if b == nil {
			continue
		}
		if b.Len() > int32(g.cfg.MaxPacketBytes) {
			continue
		}
		target, ok := pluxDest(g.target, b)
		if !ok {
			continue
		}
		seq := g.seq.Add(1)
		frame, err := encodePluxFrame(SessionStatusPlux, target, g.globalID, g.groupID, seq, b.Bytes())
		if err != nil {
			continue
		}
		g.touch()
		for _, carrier := range g.pc.carrierList() {
			carrier.enqueue(g, frame)
		}
	}
}

func (g *pluxGroup) sendClose() {
	g.closing.Store(true)
	frame, err := encodePluxClose(g.target, g.globalID, g.groupID)
	if err != nil {
		return
	}
	for _, carrier := range g.pc.carrierList() {
		carrier.enqueueClose(frame)
	}
}

func (g *pluxGroup) idleLoop() {
	idle := time.Duration(g.cfg.IdleTimeoutMs) * time.Millisecond
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case <-g.ctx.Done():
			return
		case <-timer.C:
			last := g.lastActivity.Load()
			remaining := idle - time.Since(time.Unix(0, last))
			if remaining <= 0 {
				g.finish(nil)
				return
			}
			timer.Reset(remaining)
		}
	}
}

func (g *pluxGroup) onResponse(meta *FrameMetadata, b *buf.Buffer) {
	if meta == nil || meta.GlobalID != g.globalID || meta.GroupID != g.groupID || meta.PluxSeq == 0 {
		b.Release()
		return
	}
	dest, ok := pluxDest(meta.Target, nil)
	if !ok {
		b.Release()
		return
	}
	if !g.acceptSeq(meta.PluxSeq) {
		b.Release()
		return
	}
	g.touch()
	b.UDP = &dest
	g.outMu.Lock()
	select {
	case <-g.ctx.Done():
		g.outMu.Unlock()
		b.Release()
		return
	default:
	}
	err := g.link.Writer.WriteMultiBuffer(buf.MultiBuffer{b})
	if err == nil {
		err = flushWriter(g.link.Writer)
	}
	g.outMu.Unlock()
	if err != nil {
		g.finish(err)
	}
}

// The copies of a datagram ride every carrier and arrive at their own pace,
// so a slot holds the last sequence that mapped to it and nothing is kept in
// arrival order.
func (g *pluxGroup) acceptSeq(seq uint64) bool {
	w := uint64(len(g.seen))
	if w == 0 {
		return true
	}
	g.dedupMu.Lock()
	defer g.dedupMu.Unlock()
	if seq > g.hi {
		g.hi = seq
	}
	if g.hi-seq >= w {
		return true
	}
	i := seq % w
	if g.seen[i] == seq {
		return false
	}
	g.seen[i] = seq
	return true
}

func (c *pluxCarrier) enqueue(g *pluxGroup, frame []byte) {
	if g == nil || g.ctx.Err() != nil {
		return
	}
	g.pending.Add(1)
	f := pluxFrame{g: g, data: frame}
	select {
	case c.queue <- f:
		return
	default:
	}
	// A burst outruns a short queue while the writer is not scheduled, but a
	// carrier that is still connecting has nowhere to put anything: the other
	// carriers carry the datagram, so never stall the pump for it.
	warm := c.warm
	if warm == nil {
		warm = pluxWarm
	}
	select {
	case <-warm:
	default:
		g.pending.Add(-1)
		return
	}
	t := time.NewTimer(pluxEnqueueWait)
	defer t.Stop()
	select {
	case c.queue <- f:
	case <-g.ctx.Done():
		g.pending.Add(-1)
	case <-t.C:
		g.pending.Add(-1)
	}
}

func (c *pluxCarrier) enqueueClose(frame []byte) {
	c.closeMu.Lock()
	if len(c.closes) >= pluxMaxClientGroups {
		copy(c.closes, c.closes[1:])
		c.closes[len(c.closes)-1] = frame
	} else {
		c.closes = append(c.closes, frame)
	}
	c.closeMu.Unlock()
	select {
	case c.closeWake <- struct{}{}:
	default:
	}
}

func (c *pluxCarrier) drain() {
	for {
		select {
		case f := <-c.queue:
			if f.g != nil {
				f.g.pending.Add(-1)
			}
		default:
			return
		}
	}
}

func (c *pluxCarrier) run(ctx context.Context) {
	defer c.drain()
	retry := time.Duration(c.pc.cfg.RetryIntervalMs) * time.Millisecond
	if retry <= 0 {
		retry = time.Duration(vless.DefaultPluxRetryIntervalMs) * time.Millisecond
	}
	for {
		if ctx.Err() != nil {
			return
		}
		dctx, dcancel := context.WithCancel(ctx)
		_, link, err := c.pc.c.open(dctx)
		if err != nil || link == nil {
			dcancel()
			if link != nil {
				common.Interrupt(link.Reader)
				common.Interrupt(link.Writer)
			}
			c.drain()
			if !sleepPlux(ctx, retry) {
				return
			}
			continue
		}
		if ctx.Err() != nil {
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
			dcancel()
			return
		}
		c.once.Do(func() {
			if c.warm != nil {
				close(c.warm)
			}
		})
		stop := context.AfterFunc(dctx, func() {
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
		})
		readerDone := make(chan error, 1)
		go func() {
			err := c.readLink(dctx, link)
			dcancel()
			readerDone <- err
		}()
		linkErr := c.writeLoop(ctx, link, readerDone)
		stop()
		dcancel()
		common.Interrupt(link.Writer)
		common.Interrupt(link.Reader)
		c.drain()
		if linkErr != nil && ctx.Err() == nil {
			errors.LogDebug(ctx, "PLUX carrier reconnecting: ", linkErr)
		}
		if !sleepPlux(ctx, retry) {
			return
		}
	}
}

func (c *pluxCarrier) writeFrames(link *buf.Link, frames [][]byte) error {
	if len(frames) == 0 {
		return nil
	}
	mb := make(buf.MultiBuffer, 0, len(frames))
	for _, frame := range frames {
		b := buf.NewWithSize(int32(len(frame)))
		if _, err := b.Write(frame); err != nil {
			b.Release()
			buf.ReleaseMulti(mb)
			return err
		}
		mb = append(mb, b)
	}
	if err := link.Writer.WriteMultiBuffer(mb); err != nil {
		return err
	}
	return flushWriter(link.Writer)
}

// One syscall carries a burst, a datagram per frame is far too slow.
func (c *pluxCarrier) batch(first []byte) [][]byte {
	frames := make([][]byte, 0, pluxWriteBatch)
	if first != nil {
		frames = append(frames, first)
	}
	for len(frames) < pluxWriteBatch {
		select {
		case f := <-c.queue:
			if f.g != nil {
				f.g.pending.Add(-1)
				if f.g.closing.Load() {
					continue
				}
			}
			frames = append(frames, f.data)
		default:
			return frames
		}
	}
	return frames
}

func (c *pluxCarrier) closesSnapshot() [][]byte {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if len(c.closes) == 0 {
		return nil
	}
	n := len(c.closes)
	if n > 64 {
		n = 64
	}
	return append([][]byte(nil), c.closes[:n]...)
}

func (c *pluxCarrier) dropCloses(n int) {
	c.closeMu.Lock()
	if n > len(c.closes) {
		n = len(c.closes)
	}
	for i := 0; i < n; i++ {
		c.closes[i] = nil
	}
	c.closes = c.closes[n:]
	c.closeMu.Unlock()
}

func (c *pluxCarrier) writeLoop(ctx context.Context, link *buf.Link, readerDone <-chan error) error {
	ticker := time.NewTicker(pluxKeepalivePeriod)
	defer ticker.Stop()
	for {
		for {
			frames := c.closesSnapshot()
			if len(frames) == 0 {
				break
			}
			if err := c.writeFrames(link, frames); err != nil {
				return err
			}
			c.dropCloses(len(frames))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-readerDone:
			if err == nil {
				err = io.EOF
			}
			return err
		case <-ticker.C:
			if err := c.writeFrames(link, c.pc.keepalives()); err != nil {
				return err
			}
		case <-c.closeWake:
		case f := <-c.queue:
			if f.g != nil {
				f.g.pending.Add(-1)
				if f.g.closing.Load() {
					continue
				}
			}
			if err := c.writeFrames(link, c.batch(f.data)); err != nil {
				return err
			}
		}
	}
}

func (c *pluxCarrier) readLink(ctx context.Context, link *buf.Link) error {
	reader := &buf.BufferedReader{Reader: link.Reader}
	defer func() { buf.ReleaseMulti(reader.Buffer) }()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var meta FrameMetadata
		if err := meta.Unmarshal(reader, false); err != nil {
			return err
		}
		switch meta.SessionStatus {
		case SessionStatusPlux:
			if !meta.Option.Has(OptionData) {
				continue
			}
			size, err := serial.ReadUint16(reader)
			if err != nil {
				return err
			}
			if int(size) > int(c.pc.cfg.MaxPacketBytes) {
				if _, err := io.CopyN(io.Discard, reader, int64(size)); err != nil {
					return err
				}
				continue
			}
			var b *buf.Buffer
			if size == 0 {
				b = buf.New()
			} else {
				b = buf.NewWithSize(int32(size))
				if _, err := b.ReadFullFrom(reader, int32(size)); err != nil {
					b.Release()
					return err
				}
			}
			if ctx.Err() != nil {
				b.Release()
				return ctx.Err()
			}
			if g := c.pc.group(meta.GroupID); g != nil {
				g.onResponse(&meta, b)
			} else {
				b.Release()
			}
		case SessionStatusPluxClose:
			if meta.Option.Has(OptionData) {
				return errors.New("PLUX close with payload")
			}
			if g := c.pc.group(meta.GroupID); g != nil && g.globalID == meta.GlobalID {
				g.finish(nil)
			}
		case SessionStatusKeepAlive:
			if meta.Option.Has(OptionData) {
				return errors.New("PLUX keepalive with payload")
			}
		default:
			return errors.New("unexpected PLUX carrier frame status: ", meta.SessionStatus)
		}
	}
}

func (p *pluxClient) keepalives() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	frames := make([][]byte, 0, len(p.groups))
	for _, g := range p.groups {
		if g.closing.Load() {
			continue
		}
		frame, err := encodePluxKeepalive(g.target, g.globalID, g.groupID)
		if err == nil {
			frames = append(frames, frame)
		}
	}
	return frames
}

func sleepPlux(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func pluxDest(def net.Destination, b *buf.Buffer) (net.Destination, bool) {
	d := def
	if b != nil && b.UDP != nil {
		d = *b.UDP
	}
	if d.Network == net.Network_Unknown {
		d.Network = net.Network_UDP
	}
	if d.Network != net.Network_UDP || d.Address == nil || d.Port == 0 {
		return net.Destination{}, false
	}
	switch d.Address.Family() {
	case net.AddressFamilyIPv4, net.AddressFamilyIPv6:
	case net.AddressFamilyDomain:
		if d.Address.Domain() == "" {
			return net.Destination{}, false
		}
	default:
		return net.Destination{}, false
	}
	return d, true
}

const pluxFrameOverhead = 292

func encodePluxFrame(status SessionStatus, target net.Destination, globalID, groupID [8]byte, seq uint64, payload []byte) ([]byte, error) {
	target, ok := pluxDest(target, nil)
	if !ok {
		return nil, errors.New("invalid PLUX target")
	}
	if len(payload) > int(^uint16(0)) {
		return nil, errors.New("PLUX payload too large")
	}
	meta := FrameMetadata{
		SessionStatus: status,
		Option:        OptionData,
		Target:        target,
		GlobalID:      globalID,
		GroupID:       groupID,
		PluxSeq:       seq,
	}
	frame := buf.NewWithSize(int32(len(payload)) + pluxFrameOverhead)
	if err := meta.WriteTo(frame); err != nil {
		frame.Release()
		return nil, err
	}
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(payload)))
	if _, err := frame.Write(length[:]); err != nil {
		frame.Release()
		return nil, err
	}
	if len(payload) != 0 {
		if _, err := frame.Write(payload); err != nil {
			frame.Release()
			return nil, err
		}
	}
	out := append([]byte(nil), frame.Bytes()...)
	frame.Release()
	return out, nil
}

func encodePluxKeepalive(target net.Destination, globalID, groupID [8]byte) ([]byte, error) {
	target, ok := pluxDest(target, nil)
	if !ok {
		return nil, errors.New("invalid PLUX target")
	}
	meta := FrameMetadata{
		SessionStatus: SessionStatusPlux,
		Target:        target,
		GlobalID:      globalID,
		GroupID:       groupID,
	}
	frame := buf.NewWithSize(pluxFrameOverhead)
	if err := meta.WriteTo(frame); err != nil {
		frame.Release()
		return nil, err
	}
	out := append([]byte(nil), frame.Bytes()...)
	frame.Release()
	return out, nil
}

func encodePluxClose(target net.Destination, globalID, groupID [8]byte) ([]byte, error) {
	target, ok := pluxDest(target, nil)
	if !ok {
		return nil, errors.New("invalid PLUX target")
	}
	meta := FrameMetadata{
		SessionStatus: SessionStatusPluxClose,
		Target:        target,
		GlobalID:      globalID,
		GroupID:       groupID,
	}
	frame := buf.NewWithSize(pluxFrameOverhead)
	if err := meta.WriteTo(frame); err != nil {
		frame.Release()
		return nil, err
	}
	out := append([]byte(nil), frame.Bytes()...)
	frame.Release()
	return out, nil
}

type pluxKey struct {
	user     [16]byte
	globalID [8]byte
	groupID  [8]byte
}

func pluxUserKey(ctx context.Context) ([16]byte, bool) {
	var key [16]byte
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil || inbound.User.Account == nil {
		return key, false
	}
	account, ok := inbound.User.Account.(*vless.MemoryAccount)
	if !ok || account.ID == nil {
		return key, false
	}
	id := account.ID.Bytes()
	if len(id) < len(key) {
		return key, false
	}
	copy(key[:], id[:len(key)])
	return key, true
}

var pluxGroupsRegistry = struct {
	sync.Mutex
	groups map[pluxKey]*pluxServerGroup
	users  map[[16]byte]int
	dead   map[pluxKey]time.Time
}{
	groups: make(map[pluxKey]*pluxServerGroup),
	users:  make(map[[16]byte]int),
	dead:   make(map[pluxKey]time.Time),
}

const (
	pluxDeadTTL = time.Minute
	pluxMaxDead = 4096
)

type pluxServerGroup struct {
	key    pluxKey
	ctx    context.Context
	cancel context.CancelFunc
	target net.Destination
	flow   *inboundFlow
	seq    atomic.Uint64
	start  sync.Once

	mu           sync.Mutex
	members      map[*ServerWorker]*pluxMember
	idleTimer    *time.Timer
	emptyTimer   *time.Timer
	lastActivity time.Time
	draining     bool
	closed       bool
	drainCh      chan struct{}
	closeErr     error

	dedupMu sync.Mutex
	seen    []uint64
	hi      uint64
}

var pluxQueuedBytes atomic.Int64

type pluxMember struct {
	g      *pluxServerGroup
	w      *ServerWorker
	queue  chan []byte
	mu     sync.Mutex
	queued int64
	closed bool
}

type pluxOutput struct {
	g *pluxServerGroup
}

func pluxGroupFor(ctx context.Context, w *ServerWorker, meta *FrameMetadata) (*pluxServerGroup, error) {
	userKey, ok := pluxUserKey(ctx)
	if !ok {
		return nil, errors.New("PLUX requires an authenticated VLESS user")
	}
	key := pluxKey{user: userKey, globalID: meta.GlobalID, groupID: meta.GroupID}
	pluxGroupsRegistry.Lock()
	if g := pluxGroupsRegistry.groups[key]; g != nil {
		pluxGroupsRegistry.Unlock()
		return g, nil
	}
	if t, ok := pluxGroupsRegistry.dead[key]; ok {
		if time.Since(t) < pluxDeadTTL {
			pluxGroupsRegistry.Unlock()
			return nil, nil
		}
		delete(pluxGroupsRegistry.dead, key)
	}
	if len(pluxGroupsRegistry.groups) >= pluxMaxGroups || pluxGroupsRegistry.users[userKey] >= pluxMaxGroupsUser {
		pluxGroupsRegistry.Unlock()
		return nil, nil
	}
	gctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	g := &pluxServerGroup{
		key: key, ctx: gctx, cancel: cancel, target: meta.Target,
		members:      make(map[*ServerWorker]*pluxMember),
		lastActivity: time.Now(), drainCh: make(chan struct{}),
		seen: make([]uint64, pluxDedupWindow),
	}
	g.flow = newInboundFlow(gctx, key.globalID)
	g.flow.binding = nil
	g.idleTimer = time.AfterFunc(pluxServerIdle, g.expireIdle)
	pluxGroupsRegistry.groups[key] = g
	pluxGroupsRegistry.users[userKey]++
	pluxGroupsRegistry.Unlock()
	return g, nil
}

func (g *pluxServerGroup) startDispatch(w *ServerWorker) {
	g.start.Do(func() {
		go g.dispatch(w)
	})
}

func (g *pluxServerGroup) dispatch(w *ServerWorker) {
	out := &pluxOutput{g: g}
	if w == nil || w.dispatch == nil {
		g.closeWithError(errors.New("PLUX has no dispatcher"))
		return
	}
	err := w.dispatch(g.ctx, g.target, &buf.Link{Reader: g.flow, Writer: out})
	if err != nil {
		g.closeWithError(err)
		return
	}
	g.outputClosed(nil)
}

func (g *pluxServerGroup) touch() {
	g.mu.Lock()
	g.touchLocked()
	g.mu.Unlock()
}

func (g *pluxServerGroup) acceptSeq(seq uint64) bool {
	g.dedupMu.Lock()
	defer g.dedupMu.Unlock()
	if seq > g.hi {
		g.hi = seq
	}
	if g.hi-seq >= pluxDedupWindow {
		return true
	}
	i := seq % pluxDedupWindow
	if g.seen[i] == seq {
		return false
	}
	g.seen[i] = seq
	return true
}

func (g *pluxServerGroup) touchLocked() {
	if g.closed {
		return
	}
	g.lastActivity = time.Now()
	if g.idleTimer != nil {
		g.idleTimer.Reset(pluxServerIdle)
	}
}

func (g *pluxServerGroup) addMember(w *ServerWorker) (*pluxMember, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.draining {
		return nil, io.ErrClosedPipe
	}
	if m := g.members[w]; m != nil {
		g.touchLocked()
		return m, nil
	}
	if len(g.members) >= vless.MaxPluxConnections {
		return nil, io.ErrClosedPipe
	}
	m := &pluxMember{
		g: g, w: w,
		queue: make(chan []byte, pluxMemberQueueSize),
	}
	g.members[w] = m
	if g.emptyTimer != nil {
		g.emptyTimer.Stop()
		g.emptyTimer = nil
	}
	g.touchLocked()
	go m.run()
	return m, nil
}

func (g *pluxServerGroup) isClosedOrDraining() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed || g.draining
}

func (g *pluxServerGroup) removeMember(m *pluxMember) {
	g.mu.Lock()
	if g.members[m.w] == m {
		delete(g.members, m.w)
	}
	empty := len(g.members) == 0 && !g.closed
	draining := g.draining
	if empty && !draining && g.emptyTimer == nil {
		g.emptyTimer = time.AfterFunc(pluxEmptyGroupGrace, g.expireEmpty)
	}
	if !empty && g.emptyTimer != nil && !g.closed {
		g.emptyTimer.Stop()
		g.emptyTimer = nil
	}
	shouldClose := empty && draining
	g.mu.Unlock()
	if shouldClose {
		g.closeWithError(nil)
	}
}

func (g *pluxServerGroup) expireIdle() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	elapsed := time.Since(g.lastActivity)
	if elapsed < pluxServerIdle {
		g.idleTimer.Reset(pluxServerIdle - elapsed)
		g.mu.Unlock()
		return
	}
	flow, closed := g.closeLocked(nil)
	g.mu.Unlock()
	if closed {
		g.completeClose(flow)
	}
}

func (g *pluxServerGroup) expireEmpty() {
	g.mu.Lock()
	g.emptyTimer = nil
	if len(g.members) != 0 || g.closed || g.draining {
		g.mu.Unlock()
		return
	}
	flow, closed := g.closeLocked(nil)
	g.mu.Unlock()
	if closed {
		g.completeClose(flow)
	}
}

func (g *pluxServerGroup) closeLocked(err error) (*inboundFlow, bool) {
	if g.closed {
		return nil, false
	}
	g.closed = true
	if g.closeErr == nil {
		g.closeErr = err
	}
	if g.idleTimer != nil {
		g.idleTimer.Stop()
	}
	if g.emptyTimer != nil {
		g.emptyTimer.Stop()
		g.emptyTimer = nil
	}
	if !g.draining {
		g.draining = true
		close(g.drainCh)
	}
	return g.flow, true
}

func (g *pluxServerGroup) completeClose(flow *inboundFlow) {
	pluxGroupsRegistry.Lock()
	if pluxGroupsRegistry.groups[g.key] == g {
		delete(pluxGroupsRegistry.groups, g.key)
		if len(pluxGroupsRegistry.dead) >= pluxMaxDead {
			for k, t := range pluxGroupsRegistry.dead {
				if time.Since(t) >= pluxDeadTTL {
					delete(pluxGroupsRegistry.dead, k)
				}
			}
		}
		if len(pluxGroupsRegistry.dead) < pluxMaxDead {
			pluxGroupsRegistry.dead[g.key] = time.Now()
		}
		if n := pluxGroupsRegistry.users[g.key.user]; n <= 1 {
			delete(pluxGroupsRegistry.users, g.key.user)
		} else {
			pluxGroupsRegistry.users[g.key.user] = n - 1
		}
	}
	pluxGroupsRegistry.Unlock()
	g.cancel()
	if flow != nil {
		flow.Interrupt()
		flow.finish(true)
	}
}

func (g *pluxServerGroup) closeWithError(err error) {
	g.mu.Lock()
	flow, closed := g.closeLocked(err)
	g.mu.Unlock()
	if closed {
		g.completeClose(flow)
	}
}

func (g *pluxServerGroup) outputClosed(err error) {
	if err != nil {
		g.closeWithError(err)
		return
	}
	var shouldClose bool
	g.mu.Lock()
	if !g.closed {
		if !g.draining {
			g.draining = true
			close(g.drainCh)
		}
		shouldClose = len(g.members) == 0
	}
	g.mu.Unlock()
	if shouldClose {
		g.closeWithError(nil)
	}
}

func (g *pluxServerGroup) broadcast(frame []byte) {
	g.mu.Lock()
	if g.closed || g.draining {
		g.mu.Unlock()
		return
	}
	g.touchLocked()
	members := make([]*pluxMember, 0, len(g.members))
	for _, m := range g.members {
		members = append(members, m)
	}
	g.mu.Unlock()
	for _, m := range members {
		m.enqueue(frame)
	}
}

func (m *pluxMember) enqueue(frame []byte) {
	n := int64(len(frame))
	m.mu.Lock()
	if m.closed || m.queued+n > pluxMemberQueueBytes {
		m.mu.Unlock()
		return
	}
	if pluxQueuedBytes.Add(n) > pluxGlobalQueueBytes {
		pluxQueuedBytes.Add(-n)
		m.mu.Unlock()
		return
	}
	select {
	case m.queue <- frame:
		m.queued += n
	default:
		pluxQueuedBytes.Add(-n)
	}
	m.mu.Unlock()
}

func (m *pluxMember) take(frame []byte) {
	n := int64(len(frame))
	m.mu.Lock()
	m.queued -= n
	m.mu.Unlock()
	pluxQueuedBytes.Add(-n)
}

func (m *pluxMember) release() {
	m.mu.Lock()
	m.closed = true
	for {
		select {
		case frame := <-m.queue:
			n := int64(len(frame))
			m.queued -= n
			pluxQueuedBytes.Add(-n)
		default:
			m.mu.Unlock()
			return
		}
	}
}

func (m *pluxMember) run() {
	defer m.g.removeMember(m)
	defer m.release()
	for {
		select {
		case <-m.g.drainCh:
			m.drainAndClose()
			return
		default:
		}
		select {
		case <-m.w.WaitClosed():
			return
		case <-m.g.drainCh:
			m.drainAndClose()
			return
		case frame := <-m.queue:
			m.take(frame)
			if err := m.write(frame); err != nil {
				return
			}
		}
	}
}

func (m *pluxMember) drainAndClose() {
	for {
		select {
		case frame := <-m.queue:
			m.take(frame)
			if err := m.write(frame); err != nil {
				return
			}
		default:
			frame, err := encodePluxClose(m.g.target, m.g.key.globalID, m.g.key.groupID)
			if err == nil {
				_ = m.write(frame)
			}
			return
		}
	}
}

func (m *pluxMember) write(frame []byte) error {
	b := buf.NewWithSize(int32(len(frame)))
	if _, err := b.Write(frame); err != nil {
		b.Release()
		return err
	}
	m.w.writeMutex.Lock()
	return m.w.writeAndUnlock(buf.MultiBuffer{b}, nil)
}

func (o *pluxOutput) WriteMultiBuffer(data buf.MultiBuffer) error {
	defer buf.ReleaseMulti(data)
	g := o.g
	if g == nil {
		return io.ErrClosedPipe
	}
	if g.isClosedOrDraining() {
		return io.ErrClosedPipe
	}
	for _, b := range data {
		if b == nil {
			continue
		}
		if b.Len() > int32(vless.MaxPluxPacketBytes) {
			continue
		}
		target, ok := pluxDest(g.target, b)
		if !ok {
			continue
		}
		seq := g.seq.Add(1)
		frame, err := encodePluxFrame(SessionStatusPlux, target, g.key.globalID, g.key.groupID, seq, b.Bytes())
		if err != nil {
			continue
		}
		g.broadcast(frame)
	}
	return nil
}

func (o *pluxOutput) Close() error {
	if o != nil && o.g != nil {
		o.g.outputClosed(nil)
	}
	return nil
}

func (o *pluxOutput) Interrupt() {
	if o != nil && o.g != nil {
		o.g.outputClosed(io.ErrClosedPipe)
	}
}

func (x *inboundFlow) acceptPlux(data buf.MultiBuffer) error {
	x.access.Lock()
	if !x.uplinkBound {
		x.uplinkPending += int64(data.Len())
	} else if counter := x.uplinkCounter; counter != nil {
		x.access.Unlock()
		counter.Add(int64(data.Len()))
		x.access.Lock()
	}
	defer x.access.Unlock()
	if x.requestErr != nil {
		buf.ReleaseMulti(data)
		return x.requestErr
	}
	if x.limit >= 0 && len(x.request) > 0 && flowBytes(x.request) > x.limit {
		buf.ReleaseMulti(data)
		return nil
	}
	if len(x.request) == 0 {
		x.request = data
	} else {
		x.request, _ = buf.MergeMulti(x.request, data)
	}
	x.requestWake.Broadcast()
	return nil
}

func (w *ServerWorker) touchPluxCarrier() {
	w.Lock()
	if !w.Closed() && w.timer != nil && w.idle > 0 {
		w.timer.Reset(w.idle)
	}
	w.Unlock()
}

func (w *ServerWorker) handlePluxFrame(ctx context.Context, meta *FrameMetadata, reader *buf.BufferedReader) error {
	if !w.switchEnabled {
		return errors.New("PLUX frame on non-switch flow")
	}
	if meta == nil {
		return errors.New("invalid PLUX target")
	}
	if _, ok := pluxDest(meta.Target, nil); !ok {
		return errors.New("invalid PLUX target")
	}
	if meta.GroupID == ([8]byte{}) {
		return errors.New("PLUX frame without group id")
	}
	if meta.SessionStatus == SessionStatusPluxClose {
		if meta.Option.Has(OptionData) {
			return errors.New("PLUX close with payload")
		}
		w.touchPluxCarrier()
		if userKey, ok := pluxUserKey(ctx); ok {
			key := pluxKey{user: userKey, globalID: meta.GlobalID, groupID: meta.GroupID}
			pluxGroupsRegistry.Lock()
			g := pluxGroupsRegistry.groups[key]
			pluxGroupsRegistry.Unlock()
			if g != nil {
				g.closeWithError(nil)
			}
		}
		return nil
	}
	if !meta.Option.Has(OptionData) {
		w.touchPluxCarrier()
		if userKey, ok := pluxUserKey(ctx); ok {
			key := pluxKey{user: userKey, globalID: meta.GlobalID, groupID: meta.GroupID}
			pluxGroupsRegistry.Lock()
			g := pluxGroupsRegistry.groups[key]
			pluxGroupsRegistry.Unlock()
			if g != nil {
				if _, err := g.addMember(w); err == nil {
					g.touch()
				}
			}
		}
		return nil
	}
	size, err := serial.ReadUint16(reader)
	if err != nil {
		return err
	}
	if int(size) > int(vless.MaxPluxPacketBytes) {
		return errors.New("PLUX request packet too large: ", size)
	}
	var b *buf.Buffer
	if size == 0 {
		b = buf.New()
	} else {
		b = buf.NewWithSize(int32(size))
		if _, err := b.ReadFullFrom(reader, int32(size)); err != nil {
			b.Release()
			return err
		}
	}
	if meta.PluxSeq == 0 {
		b.Release()
		return errors.New("PLUX data frame without sequence number")
	}
	dest := meta.Target
	b.UDP = &dest
	w.touchPluxCarrier()
	g, err := pluxGroupFor(ctx, w, meta)
	if err != nil {
		b.Release()
		return err
	}
	if g == nil {
		b.Release()
		return nil
	}
	if g.isClosedOrDraining() {
		b.Release()
		return nil
	}
	if _, err := g.addMember(w); err != nil {
		b.Release()
		if errors.Cause(err) == io.ErrClosedPipe {
			return nil
		}
		return err
	}
	g.startDispatch(w)
	if !g.acceptSeq(meta.PluxSeq) {
		b.Release()
		g.touch()
		return nil
	}
	if err := g.flow.acceptPlux(buf.MultiBuffer{b}); err != nil {
		g.closeWithError(err)
		return nil
	}
	g.touch()
	return nil
}
