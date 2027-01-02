package turn

import (
	"context"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/stun/v3"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	defaultTimeout  = 5 * time.Second
	defaultLifetime = 600 * time.Second
	defaultIdle     = 300 * time.Second

	minTimeout  = 500 * time.Millisecond
	maxTimeout  = 30 * time.Second
	minLifetime = time.Minute
	maxLifetime = time.Hour

	tickInterval = 2 * time.Second
	permLifetime = 300 * time.Second
	permRenew    = 60 * time.Second
	chanLifetime = 300 * time.Second
	chanRenew    = 60 * time.Second

	maxPermBatch = 8
	maxChanWork  = 4
	bindAfter    = 4
)

var (
	errClosed      = errors.New("turn: allocation closed")
	errTimeout     = errors.New("turn: request timeout")
	errTooBig      = errors.New("turn: packet too large")
	errShortPacket = errors.New("turn: short buffer")
)

type allocation struct {
	cfg    *Config
	sock   xnet.PacketConn
	server net.Addr

	username string
	password string

	relayed *net.UDPAddr

	authMu    sync.Mutex
	realm     string
	nonce     string
	integrity stun.MessageIntegrity

	txMu sync.Mutex
	txs  map[[stun.TransactionIDSize]byte]chan *stun.Message

	peerMu   sync.Mutex
	peers    map[string]*peer
	byChan   map[uint16]*peer
	nextChan uint16
	freeChan []uint16

	refs        atomic.Int32
	idleAt      atomic.Int64
	lifetime    atomic.Int64
	nextRefresh atomic.Int64

	closed atomic.Bool
	done   chan struct{}
	cancel context.CancelFunc
	onStop func()
}

type peer struct {
	a    *allocation
	addr *net.UDPAddr
	key  string

	mu        sync.Mutex
	conns     map[*conn]struct{}
	permUntil time.Time
	pending   chan struct{}
	ch        uint16
	chUntil   time.Time
	binding   bool
	sent      int
	bindNext  time.Time
	lastUsed  time.Time
}

type entry struct {
	cfg      *Config
	mu       sync.Mutex
	alloc    *allocation
	building chan struct{}
	lastErr  error
}

var entries sync.Map

func entryOf(cfg *Config) *entry {
	if v, ok := entries.Load(cfg); ok {
		return v.(*entry)
	}
	e := &entry{cfg: cfg}
	if v, ok := entries.LoadOrStore(cfg, e); ok {
		return v.(*entry)
	}
	return e
}

func (e *entry) acquire(ctx context.Context, dialer *internet.MaskDialer) (*allocation, error) {
	e.mu.Lock()
	if a := e.alloc; a != nil && !a.closed.Load() {
		a.retain()
		e.mu.Unlock()
		return a, nil
	}
	if wait := e.building; wait != nil {
		e.mu.Unlock()
		<-wait
		e.mu.Lock()
		defer e.mu.Unlock()
		if a := e.alloc; a != nil && !a.closed.Load() {
			a.retain()
			return a, nil
		}
		return nil, e.lastErr
	}
	wait := make(chan struct{})
	e.building = wait
	e.mu.Unlock()

	a, err := newAllocation(ctx, e, dialer)

	e.mu.Lock()
	e.building = nil
	if err != nil {
		e.lastErr = err
		e.mu.Unlock()
		close(wait)
		return nil, err
	}
	e.alloc = a
	a.retain()
	e.mu.Unlock()
	close(wait)
	return a, nil
}

func (e *entry) forget(a *allocation) {
	e.mu.Lock()
	if e.alloc == a {
		e.alloc = nil
	}
	e.mu.Unlock()
}

func newAllocation(ctx context.Context, e *entry, dialer *internet.MaskDialer) (*allocation, error) {
	if dialer == nil || dialer.DialUDP == nil {
		return nil, errors.New("turn: dialer does not support UDP")
	}
	var lastErr error
	for _, entry := range e.cfg.GetServers() {
		addr, err := ParseServer(entry.GetServer())
		if err != nil {
			lastErr = err
			continue
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			lastErr = err
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			lastErr = err
			continue
		}
		sock, serverAddr, err := dialer.DialUDP(ctx, xnet.UDPDestination(xnet.ParseAddress(host), xnet.Port(port)))
		if err != nil {
			lastErr = errors.New("turn: connect ", addr).Base(err)
			continue
		}
		if sock == nil || serverAddr == nil {
			if sock != nil {
				_ = sock.Close()
			}
			lastErr = errors.New("turn: unsupported dialer")
			continue
		}
		a := &allocation{
			cfg:      e.cfg,
			sock:     sock,
			server:   serverAddr,
			username: entry.GetUsername(),
			password: entry.GetPassword(),
			txs:      make(map[[stun.TransactionIDSize]byte]chan *stun.Message),
			peers:    make(map[string]*peer),
			byChan:   make(map[uint16]*peer),
			nextChan: channelMin,
			done:     make(chan struct{}),
		}
		a.lifetime.Store(int64(defaultLifetime))
		allocCtx, cancel := xctx.ContextWithParents(context.WithoutCancel(ctx), dialer.Owner())
		a.cancel = cancel
		a.onStop = func() { e.forget(a) }
		go func() {
			select {
			case <-allocCtx.Done():
				a.stop()
			case <-a.done:
			}
		}()
		go a.readLoop()
		if err := a.allocate(); err != nil {
			a.stop()
			lastErr = errors.New("turn: ", addr).Base(err)
			continue
		}
		go a.refreshLoop()
		return a, nil
	}
	if lastErr == nil {
		lastErr = errors.New("turn: no server configured")
	}
	return nil, lastErr
}

func (a *allocation) timeout() time.Duration {
	return a.cfg.dialTimeout()
}

func (a *allocation) lifeTime() time.Duration {
	v := a.lifetime.Load()
	if v <= 0 {
		return defaultLifetime
	}
	return time.Duration(v)
}

func (a *allocation) requestedLifetime() time.Duration {
	v := a.cfg.GetLifetime()
	if v <= 0 {
		return defaultLifetime
	}
	return clamp(time.Duration(v)*time.Second, minLifetime, maxLifetime)
}

func (a *allocation) message(method stun.Method, attrs ...stun.Setter) (*stun.Message, error) {
	setters := make([]stun.Setter, 0, len(attrs)+6)
	setters = append(setters, stun.NewType(method, stun.ClassRequest))
	setters = append(setters, attrs...)
	a.authMu.Lock()
	integ, realm, nonce := a.integrity, a.realm, a.nonce
	a.authMu.Unlock()
	if len(integ) > 0 && realm != "" && nonce != "" {
		setters = append(setters, stun.NewUsername(a.username), stun.NewRealm(realm), stun.NewNonce(nonce), integ)
	}
	setters = append(setters, stun.Fingerprint)
	return stun.Build(setters...)
}

func (a *allocation) roundTrip(m *stun.Message, timeout time.Duration) (*stun.Message, error) {
	txid := m.TransactionID
	ch := make(chan *stun.Message, 1)
	a.txMu.Lock()
	a.txs[txid] = ch
	a.txMu.Unlock()
	defer func() {
		a.txMu.Lock()
		delete(a.txs, txid)
		a.txMu.Unlock()
	}()
	end := time.Now().Add(timeout)
	rto := 400 * time.Millisecond
	for {
		if _, err := a.sock.WriteTo(m.Raw, a.server); err != nil {
			return nil, err
		}
		rem := time.Until(end)
		if rem <= 0 {
			return nil, errTimeout
		}
		wait := rto
		if wait > rem {
			wait = rem
		}
		timer := time.NewTimer(wait)
		select {
		case resp := <-ch:
			timer.Stop()
			return resp, nil
		case <-a.done:
			timer.Stop()
			return nil, errClosed
		case <-timer.C:
			if !time.Now().Before(end) {
				return nil, errTimeout
			}
			if rto < 2*time.Second {
				rto *= 2
			}
		}
	}
}

func (a *allocation) call(method stun.Method, timeout time.Duration, attrs ...stun.Setter) (*stun.Message, error) {
	m, err := a.message(method, attrs...)
	if err != nil {
		return nil, err
	}
	return a.roundTrip(m, timeout)
}

func (a *allocation) callAuth(method stun.Method, attrs ...stun.Setter) (*stun.Message, error) {
	resp, err := a.call(method, a.timeout(), attrs...)
	if err != nil {
		return nil, err
	}
	if resp.Type.Class != stun.ClassErrorResponse {
		return resp, nil
	}
	if code, _ := errorCode(resp); code == stun.CodeStaleNonce {
		if err := a.authorize(resp); err != nil {
			return nil, err
		}
		return a.call(method, a.timeout(), attrs...)
	}
	return resp, nil
}

func (a *allocation) authorize(m *stun.Message) error {
	var realm stun.Realm
	_ = realm.GetFrom(m)
	var nonce stun.Nonce
	if err := nonce.GetFrom(m); err != nil {
		return errors.New("turn: nonce missing").Base(err)
	}
	a.authMu.Lock()
	defer a.authMu.Unlock()
	if len(realm) > 0 {
		a.realm = realm.String()
	}
	if a.realm == "" {
		return errors.New("turn: realm missing")
	}
	a.nonce = nonce.String()
	a.integrity = stun.NewLongTermIntegrity(a.username, a.realm, a.password)
	return nil
}

func (a *allocation) allocate() error {
	deadline := time.Now().Add(a.timeout())
	remain := func() time.Duration {
		d := time.Until(deadline)
		if d < 200*time.Millisecond {
			return 200 * time.Millisecond
		}
		return d
	}
	for attempt := 0; attempt < 3; attempt++ {
		resp, err := a.call(stun.MethodAllocate, remain(), requestedTransport(), lifetimeAttr(uint32(a.requestedLifetime()/time.Second)))
		if err != nil {
			return err
		}
		if resp.Type.Class == stun.ClassErrorResponse {
			code, _ := errorCode(resp)
			if code != stun.CodeUnauthorized && code != stun.CodeStaleNonce {
				return responseError("allocate", resp)
			}
			if err := a.authorize(resp); err != nil {
				return err
			}
			continue
		}
		relayed, ok := parseRelayed(resp)
		if !ok {
			return errors.New("turn: relayed address missing")
		}
		a.relayed = relayed
		life := defaultLifetime
		if secs, ok := parseLifetime(resp); ok && secs > 0 {
			life = time.Duration(secs) * time.Second
		}
		a.lifetime.Store(int64(clamp(life, minLifetime, maxLifetime)))
		a.nextRefresh.Store(time.Now().Add(a.lifeTime() * 2 / 3).UnixNano())
		return nil
	}
	return errors.New("turn: authentication failed")
}

func (a *allocation) refresh() error {
	resp, err := a.callAuth(stun.MethodRefresh, lifetimeAttr(uint32(a.lifeTime()/time.Second)))
	if err != nil {
		return err
	}
	if resp.Type.Class != stun.ClassSuccessResponse {
		return responseError("refresh", resp)
	}
	if secs, ok := parseLifetime(resp); ok && secs > 0 {
		a.lifetime.Store(int64(clamp(time.Duration(secs)*time.Second, minLifetime, maxLifetime)))
	}
	a.nextRefresh.Store(time.Now().Add(a.lifeTime() * 2 / 3).UnixNano())
	return nil
}

func (a *allocation) deallocate() {
	m, err := a.message(stun.MethodRefresh, lifetimeAttr(0))
	if err != nil {
		return
	}
	_, _ = a.sock.WriteTo(m.Raw, a.server)
}

func (a *allocation) permission(addrs ...*net.UDPAddr) error {
	if len(addrs) == 0 {
		return nil
	}
	attrs := make([]stun.Setter, 0, len(addrs))
	for _, addr := range addrs {
		attrs = append(attrs, peerAttr(addr.IP, addr.Port))
	}
	resp, err := a.callAuth(stun.MethodCreatePermission, attrs...)
	if err != nil {
		return err
	}
	if resp.Type.Class != stun.ClassSuccessResponse {
		return responseError("create permission", resp)
	}
	return nil
}

func (a *allocation) refreshPerms(peers []*peer) {
	addrs := make([]*net.UDPAddr, 0, len(peers))
	for _, p := range peers {
		addrs = append(addrs, p.addr)
	}
	err := a.permission(addrs...)
	if err == nil {
		for _, p := range peers {
			p.mu.Lock()
			p.permUntil = time.Now().Add(permLifetime)
			p.mu.Unlock()
		}
		return
	}
	for _, p := range peers {
		if a.permission(p.addr) == nil {
			p.mu.Lock()
			p.permUntil = time.Now().Add(permLifetime)
			p.mu.Unlock()
			continue
		}
		p.mu.Lock()
		p.permUntil = time.Now()
		p.mu.Unlock()
	}
}

func (a *allocation) bindChannel(p *peer, ch uint16) error {
	resp, err := a.callAuth(stun.MethodChannelBind, channelAttr(ch), peerAttr(p.addr.IP, p.addr.Port))
	if err != nil {
		return err
	}
	if resp.Type.Class != stun.ClassSuccessResponse {
		return responseError("channel bind", resp)
	}
	return nil
}

func (a *allocation) peerFor(addr *net.UDPAddr) *peer {
	key := addr.String()
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	if p, ok := a.peers[key]; ok {
		return p
	}
	p := &peer{a: a, addr: addr, key: key, conns: make(map[*conn]struct{}), lastUsed: time.Now()}
	a.peers[key] = p
	return p
}

func (a *allocation) takeChannel() (uint16, bool) {
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	if n := len(a.freeChan); n > 0 {
		ch := a.freeChan[n-1]
		a.freeChan = a.freeChan[:n-1]
		return ch, true
	}
	if a.nextChan > channelMax {
		return 0, false
	}
	ch := a.nextChan
	a.nextChan++
	return ch, true
}

func (a *allocation) send(p *peer, payload []byte) (int, error) {
	if a.closed.Load() {
		return 0, errClosed
	}
	if len(payload) == 0 {
		return 0, nil
	}
	if len(payload) > maxPacketSize {
		return 0, errTooBig
	}
	now := time.Now()
	p.mu.Lock()
	p.lastUsed = now
	p.sent++
	sent := p.sent
	ch, chUntil := p.ch, p.chUntil
	p.mu.Unlock()
	if ch != 0 && now.Before(chUntil) {
		if err := a.writeChannel(ch, payload); err == nil {
			return len(payload), nil
		}
		p.mu.Lock()
		if p.ch == ch {
			p.ch = 0
		}
		p.mu.Unlock()
	}
	if err := a.ensurePermission(p); err != nil {
		return 0, err
	}
	if sent >= bindAfter {
		a.bindAsync(p)
	}
	m, err := stun.Build(
		stun.NewType(stun.MethodSend, stun.ClassIndication),
		dataAttr(payload),
		peerAttr(p.addr.IP, p.addr.Port),
		stun.Fingerprint,
	)
	if err != nil {
		return 0, err
	}
	if _, err := a.sock.WriteTo(m.Raw, a.server); err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (a *allocation) ensurePermission(p *peer) error {
	now := time.Now()
	p.mu.Lock()
	if !p.permUntil.IsZero() && now.Add(permRenew).Before(p.permUntil) {
		p.mu.Unlock()
		return nil
	}
	if wait := p.pending; wait != nil {
		p.mu.Unlock()
		select {
		case <-wait:
		case <-time.After(a.timeout()):
			return errTimeout
		case <-a.done:
			return errClosed
		}
		p.mu.Lock()
		ok := time.Now().Before(p.permUntil)
		p.mu.Unlock()
		if !ok {
			return errors.New("turn: permission denied for ", p.addr)
		}
		return nil
	}
	wait := make(chan struct{})
	p.pending = wait
	p.mu.Unlock()

	err := a.permission(p.addr)

	p.mu.Lock()
	if err == nil {
		p.permUntil = time.Now().Add(permLifetime)
	}
	p.pending = nil
	close(wait)
	p.mu.Unlock()
	return err
}

func (a *allocation) writeChannel(ch uint16, payload []byte) error {
	_, err := a.sock.WriteTo(encodeChannel(ch, payload), a.server)
	return err
}

func (a *allocation) bindAsync(p *peer) {
	if a.cfg.GetDisableChannelBind() {
		return
	}
	p.mu.Lock()
	if p.binding || p.ch != 0 || time.Now().Before(p.bindNext) {
		p.mu.Unlock()
		return
	}
	p.binding = true
	p.mu.Unlock()
	go func() {
		ch, ok := a.takeChannel()
		if !ok {
			p.mu.Lock()
			p.binding = false
			p.mu.Unlock()
			return
		}
		a.peerMu.Lock()
		a.byChan[ch] = p
		a.peerMu.Unlock()
		err := a.bindChannel(p, ch)
		p.mu.Lock()
		p.binding = false
		if err != nil {
			p.bindNext = time.Now().Add(30 * time.Second)
		} else {
			p.ch = ch
			p.chUntil = time.Now().Add(chanLifetime)
		}
		p.mu.Unlock()
		if err != nil {
			a.peerMu.Lock()
			delete(a.byChan, ch)
			a.peerMu.Unlock()
		}
	}()
}

func (a *allocation) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, _, err := a.sock.ReadFrom(buf)
		if err != nil {
			a.stop()
			return
		}
		if n <= 0 {
			continue
		}
		pkt := buf[:n]
		switch {
		case stun.IsMessage(pkt):
			m := &stun.Message{Raw: append([]byte(nil), pkt...)}
			if err := m.Decode(); err != nil {
				continue
			}
			a.handleMessage(m)
		case isChannelData(pkt):
			a.handleChannel(pkt)
		}
	}
}

func (a *allocation) handleMessage(m *stun.Message) {
	switch m.Type.Class {
	case stun.ClassSuccessResponse, stun.ClassErrorResponse:
		a.txMu.Lock()
		ch := a.txs[m.TransactionID]
		a.txMu.Unlock()
		if ch != nil {
			select {
			case ch <- m:
			default:
			}
		}
	case stun.ClassIndication:
		if m.Type.Method == stun.MethodData {
			a.handleData(m)
		}
	}
}

func (a *allocation) handleData(m *stun.Message) {
	p, ok := parsePeer(m)
	if !ok {
		return
	}
	data, err := m.Get(stun.AttrData)
	if err != nil {
		return
	}
	a.deliver(p, data)
}

func (a *allocation) handleChannel(pkt []byte) {
	ch, payload, ok := parseChannel(pkt)
	if !ok {
		return
	}
	a.peerMu.Lock()
	p := a.byChan[ch]
	a.peerMu.Unlock()
	if p == nil {
		return
	}
	a.deliver(p.addr, payload)
}

func (a *allocation) deliver(addr *net.UDPAddr, payload []byte) {
	a.peerMu.Lock()
	p := a.peers[addr.String()]
	a.peerMu.Unlock()
	if p == nil {
		return
	}
	p.mu.Lock()
	conns := make([]*conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.lastUsed = time.Now()
	p.mu.Unlock()
	if len(conns) == 0 {
		return
	}
	for _, c := range conns {
		c.push(payload)
	}
}

func (a *allocation) snapshot() []*peer {
	a.peerMu.Lock()
	ps := make([]*peer, 0, len(a.peers))
	for _, p := range a.peers {
		ps = append(ps, p)
	}
	a.peerMu.Unlock()
	return ps
}

func (a *allocation) evict(p *peer) {
	p.mu.Lock()
	ch := p.ch
	p.ch = 0
	p.mu.Unlock()
	a.peerMu.Lock()
	delete(a.peers, p.key)
	if ch != 0 {
		delete(a.byChan, ch)
		a.freeChan = append(a.freeChan, ch)
	}
	a.peerMu.Unlock()
}

func (a *allocation) refreshLoop() {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	fails := 0
	for {
		select {
		case <-a.done:
			return
		case <-ticker.C:
		}
		now := time.Now()
		if now.UnixNano() >= a.nextRefresh.Load() {
			if err := a.refresh(); err != nil {
				fails++
				if fails >= 3 {
					a.stop()
					return
				}
				a.nextRefresh.Store(now.Add(tickInterval).UnixNano())
				continue
			}
			fails = 0
			continue
		}
		if a.refs.Load() == 0 {
			if at := a.idleAt.Load(); at != 0 && now.UnixNano() >= at {
				a.deallocate()
				a.stop()
				return
			}
		}
		a.maintain(now)
	}
}

func (a *allocation) maintain(now time.Time) {
	var (
		permPeers []*peer
		chanPeer  *peer
		evict     []*peer
	)
	idle := a.cfg.idleTime()
	for _, p := range a.snapshot() {
		p.mu.Lock()
		active := len(p.conns) > 0
		lastUsed := p.lastUsed
		needPerm := active && (p.permUntil.IsZero() || now.Add(permRenew).After(p.permUntil)) && p.pending == nil
		rebind := active && p.ch != 0 && now.Add(chanRenew).After(p.chUntil) && chanPeer == nil
		idleOut := !active && now.Sub(lastUsed) > idle
		if rebind {
			chanPeer = p
		}
		p.mu.Unlock()
		if needPerm {
			permPeers = append(permPeers, p)
		}
		if idleOut {
			evict = append(evict, p)
		}
	}
	for _, p := range evict {
		a.evict(p)
	}
	if len(permPeers) > maxPermBatch {
		permPeers = permPeers[:maxPermBatch]
	}
	if len(permPeers) > 0 {
		a.refreshPerms(permPeers)
	}
	if chanPeer != nil {
		p := chanPeer
		p.mu.Lock()
		ch := p.ch
		p.mu.Unlock()
		if err := a.bindChannel(p, ch); err == nil {
			p.mu.Lock()
			p.chUntil = time.Now().Add(chanLifetime)
			p.mu.Unlock()
		}
	}
}

func (a *allocation) retain() {
	a.refs.Add(1)
	a.idleAt.Store(0)
}

func (a *allocation) release() {
	if a.refs.Add(-1) > 0 {
		return
	}
	a.idleAt.Store(time.Now().Add(a.cfg.idleTime()).UnixNano())
}

func (a *allocation) stop() {
	if !a.closed.CompareAndSwap(false, true) {
		return
	}
	close(a.done)
	if a.cancel != nil {
		a.cancel()
	}
	_ = a.sock.Close()
	if a.onStop != nil {
		a.onStop()
	}
}

func clamp(d, low, high time.Duration) time.Duration {
	if d < low {
		return low
	}
	if d > high {
		return high
	}
	return d
}

func (c *Config) dialTimeout() time.Duration {
	d := time.Duration(c.GetTimeout()) * time.Millisecond
	if d <= 0 {
		return defaultTimeout
	}
	return clamp(d, minTimeout, maxTimeout)
}

func (c *Config) idleTime() time.Duration {
	d := time.Duration(c.GetIdle()) * time.Second
	if d <= 0 {
		return defaultIdle
	}
	return clamp(d, time.Second, maxLifetime)
}
