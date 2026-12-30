package realm

import (
	"context"
	stderrors "errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	xerrors "github.com/xtls/xray-core/common/errors"
	"golang.org/x/sync/singleflight"
)

const realmConnectSTUNCacheTTL = 10 * time.Second

var (
	errRealmSessionInvalid = stderrors.New("realm session invalid")
	errRealmSessionLost    = stderrors.New("realm session lost")
)

type realmSession struct {
	id  string
	ttl int
}

type realmServerRuntime struct {
	cancel      context.CancelFunc
	client      *Client
	realmID     string
	punchConn   *PunchPacketConn
	stunServers []string
	puncher     *ServerPuncher
	config      *Config
	family      AddrFamily
	mapper      *PortMapper

	mu      sync.Mutex
	session realmSession
	addrs   []netip.AddrPort
	addrsAt time.Time

	connectSF singleflight.Group
}

type realmServerConn struct {
	*PunchPacketConn
	runtime   *realmServerRuntime
	closeOnce sync.Once
	closeErr  error
}

func (c *realmServerConn) Close() error {
	c.closeOnce.Do(func() {
		deregErr := c.runtime.Close()
		closeErr := c.PunchPacketConn.Close()
		c.closeErr = deregErr
		if c.closeErr == nil {
			c.closeErr = closeErr
		}
	})
	return c.closeErr
}

func NewConnServer(ctx context.Context, config *Config, conn net.PacketConn) (net.PacketConn, error) {
	if config == nil {
		return nil, fmt.Errorf("realm: config is required")
	}
	if conn == nil {
		return nil, fmt.Errorf("realm: UDP socket is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	addr, err := ParseAddr(config.Url)
	if err != nil {
		return nil, err
	}
	family, network, err := realmIPMode(config.IpMode)
	if err != nil {
		return nil, fmt.Errorf("realm: %w", err)
	}
	if err := validateRealmDurations(config); err != nil {
		return nil, err
	}
	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, fmt.Errorf("realm: server requires a UDP socket, got %T", conn.LocalAddr())
	}
	if addr.LocalPort != 0 && addr.LocalPort != localAddr.Port {
		return nil, fmt.Errorf("realm: lport %d does not match UDP listening port %d", addr.LocalPort, localAddr.Port)
	}
	if ip := localAddr.IP; ip != nil && !ip.IsUnspecified() {
		isIPv4 := ip.To4() != nil
		if network == "udp4" && !isIPv4 {
			return nil, fmt.Errorf("realm: ipMode v4 does not match UDP listening address %s", localAddr)
		}
		if network == "udp6" && isIPv4 {
			return nil, fmt.Errorf("realm: ipMode v6 does not match UDP listening address %s", localAddr)
		}
	}

	punchConn, err := NewPunchPacketConn(conn, 0)
	if err != nil {
		return nil, fmt.Errorf("realm: create punch packet conn: %w", err)
	}
	runtimeCtx, cancel := context.WithCancel(ctx)
	client, err := NewClientFromAddr(addr, config.realmHTTPClient())
	if err != nil {
		cancel()
		return nil, fmt.Errorf("realm: create rendezvous client: %w", err)
	}
	puncher, err := NewServerPuncher(runtimeCtx, punchConn)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("realm: create server puncher: %w", err)
	}
	runtime := &realmServerRuntime{
		cancel:      cancel,
		client:      client,
		realmID:     addr.RealmID,
		punchConn:   punchConn,
		stunServers: realmSTUNServers(addr, config.StunServers),
		puncher:     puncher,
		config:      config,
		family:      family,
	}
	success := false
	defer func() {
		if !success {
			cancel()
			if runtime.mapper != nil {
				_ = runtime.mapper.Close()
			}
		}
	}()

	runtime.mapper = newRealmPortMapper(runtimeCtx, addr.RealmID, localAddr.Port, config.PortMapping)
	if _, _, err := runtime.refreshAddrsDirect(runtimeCtx); err != nil {
		return nil, fmt.Errorf("realm: STUN discovery: %w", err)
	}
	sess, err := runtime.register(runtimeCtx)
	if err != nil {
		return nil, fmt.Errorf("realm: register: %w", err)
	}
	runtime.setSession(sess)
	if runtime.mapper != nil {
		go realmPortMapLoop(runtimeCtx, addr.RealmID, runtime.mapper)
	}
	go runtime.run(runtimeCtx, sess)
	success = true
	return &realmServerConn{PunchPacketConn: punchConn, runtime: runtime}, nil
}

func (r *realmServerRuntime) run(ctx context.Context, sess realmSession) {
	for ctx.Err() == nil {
		if err := r.runSession(ctx, sess); err != nil && ctx.Err() == nil {
			xerrors.LogWarning(ctx, "[realm] session lost: realm=", r.realmID, " err=", err)
		}
		sess = r.registerWithBackoff(ctx)
		if sess.id == "" {
			return
		}
	}
}

func (r *realmServerRuntime) registerWithBackoff(ctx context.Context) realmSession {
	backoff := time.Second
	for ctx.Err() == nil {
		if _, _, err := r.refreshAddrs(ctx); err != nil {
			xerrors.LogWarning(ctx, "[realm] STUN refresh before re-register failed: realm=", r.realmID, " err=", err)
		}
		sess, err := r.register(ctx)
		if err == nil {
			r.setSession(sess)
			return sess
		}
		if isRealmRegisterFatal(err) {
			xerrors.LogError(ctx, "[realm] re-register rejected; giving up: realm=", r.realmID, " err=", err)
			return realmSession{}
		}
		xerrors.LogWarning(ctx, "[realm] re-register failed: realm=", r.realmID, " err=", err)
		xerrors.LogDebug(ctx, "[realm] re-register scheduled: realm=", r.realmID, " backoff=", formatLogDuration(backoff))
		if !sleepContext(ctx, backoff) {
			return realmSession{}
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
	return realmSession{}
}

func (r *realmServerRuntime) register(ctx context.Context) (realmSession, error) {
	localAddrs := r.currentAddrs()
	xerrors.LogDebug(ctx, "[realm] registration started: realm=", r.realmID, " addresses=", addrPortStrings(localAddrs))
	start := time.Now()
	registerResp, err := r.client.Register(ctx, r.realmID, addrPortStrings(localAddrs))
	if err != nil {
		return realmSession{}, err
	}
	sess := realmSession{id: registerResp.SessionID, ttl: registerResp.TTL}
	xerrors.LogDebug(ctx, "[realm] registration completed: realm=", r.realmID, " ttl=", sess.ttl,
		" duration=", formatLogDuration(time.Since(start)))
	xerrors.LogInfo(ctx, "[realm] registered: realm=", r.realmID, " addresses=", addrPortStrings(localAddrs), " ttl=", sess.ttl)
	return sess, nil
}

func (r *realmServerRuntime) runSession(ctx context.Context, sess realmSession) error {
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, 2)
	go func() { errCh <- r.heartbeatLoop(sessionCtx, sess) }()
	go func() { errCh <- r.eventsLoop(sessionCtx, sess) }()
	err := <-errCh
	cancel()
	return err
}

func (r *realmServerRuntime) heartbeatLoop(ctx context.Context, sess realmSession) error {
	interval := time.Duration(r.config.HeartbeatInterval)
	if interval == 0 {
		interval = sessionTTLDuration(sess.ttl) / 2
		if interval <= 0 {
			interval = 15 * time.Second
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastOK := time.Now()
	lastPublished := r.currentAddrs()
	for {
		select {
		case <-ctx.Done():
			xerrors.LogDebug(ctx, "[realm] heartbeat loop stopped: realm=", r.realmID)
			return ctx.Err()
		case <-ticker.C:
			xerrors.LogDebug(ctx, "[realm] heartbeat started: realm=", r.realmID)
			start := time.Now()
			req := HeartbeatRequest{}
			if current := r.currentAddrs(); !slices.Equal(current, lastPublished) {
				req.Addresses = addrPortStrings(current)
				lastPublished = current
				xerrors.LogDebug(ctx, "[realm] addresses changed: realm=", r.realmID, " addresses=", req.Addresses)
			}
			resp, err := r.client.Heartbeat(ctx, r.realmID, sess.id, req)
			if err != nil {
				if isRealmSessionInvalid(err) {
					return errRealmSessionInvalid
				}
				xerrors.LogWarning(ctx, "[realm] heartbeat failed: realm=", r.realmID, " err=", err)
				if time.Since(lastOK) > sessionTTLDuration(sess.ttl) {
					return errRealmSessionLost
				}
				continue
			}
			lastOK = time.Now()
			xerrors.LogDebug(ctx, "[realm] heartbeat completed: realm=", r.realmID, " ttl=", resp.TTL,
				" addressesUpdated=", len(req.Addresses) > 0, " duration=", formatLogDuration(time.Since(start)))
			if r.config.HeartbeatInterval == 0 && resp.TTL > 0 {
				next := time.Duration(resp.TTL) * time.Second / 2
				if next > 0 && next != interval {
					interval = next
					ticker.Reset(interval)
				}
			}
		}
	}
}

func (r *realmServerRuntime) eventsLoop(ctx context.Context, sess realmSession) error {
	backoff := time.Second
	lastOK := time.Now()
	for {
		if ctx.Err() != nil {
			xerrors.LogDebug(ctx, "[realm] events loop stopped: realm=", r.realmID)
			return ctx.Err()
		}
		xerrors.LogDebug(ctx, "[realm] events stream connecting: realm=", r.realmID)
		stream, err := r.client.Events(ctx, r.realmID, sess.id)
		if err != nil {
			if isRealmSessionInvalid(err) {
				return errRealmSessionInvalid
			}
			xerrors.LogWarning(ctx, "[realm] events stream failed: realm=", r.realmID, " err=", err)
			if time.Since(lastOK) > sessionTTLDuration(sess.ttl) {
				return errRealmSessionLost
			}
			xerrors.LogDebug(ctx, "[realm] events stream reconnect scheduled: realm=", r.realmID,
				" backoff=", formatLogDuration(backoff))
			if !sleepContext(ctx, backoff) {
				return ctx.Err()
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		lastOK = time.Now()
		xerrors.LogDebug(ctx, "[realm] events stream connected: realm=", r.realmID)
		backoff = time.Second
		for {
			ev, err := stream.Next()
			if err != nil {
				_ = stream.Close()
				if ctx.Err() == nil {
					xerrors.LogWarning(ctx, "[realm] events stream dropped: realm=", r.realmID, " err=", err)
				}
				break
			}
			lastOK = time.Now()
			xerrors.LogDebug(ctx, "[realm] punch event received: realm=", r.realmID,
				" attempt=", shortAttempt(ev.Nonce), " addresses=", ev.Addresses)
			go r.respond(ctx, ev)
		}
	}
}

func (r *realmServerRuntime) connectAddrs(ctx context.Context) ([]netip.AddrPort, error) {
	if cached := r.cachedAddrs(); cached != nil {
		return cached, nil
	}
	v, err, _ := r.connectSF.Do("stun", func() (any, error) {
		if cached := r.cachedAddrs(); cached != nil {
			return cached, nil
		}
		addrs, _, err := r.refreshAddrs(ctx)
		if err != nil {
			return nil, err
		}
		return addrs, nil
	})
	if err != nil {
		if fallback := r.currentAddrs(); len(fallback) > 0 {
			return fallback, err
		}
		return nil, err
	}
	return v.([]netip.AddrPort), nil
}

func (r *realmServerRuntime) cachedAddrs() []netip.AddrPort {
	r.mu.Lock()
	if r.addrs == nil || time.Since(r.addrsAt) >= realmConnectSTUNCacheTTL {
		r.mu.Unlock()
		return nil
	}
	addrs := append([]netip.AddrPort(nil), r.addrs...)
	r.mu.Unlock()
	return r.withMappedAddr(addrs)
}

func (r *realmServerRuntime) withMappedAddr(addrs []netip.AddrPort) []netip.AddrPort {
	if r.mapper == nil {
		return addrs
	}
	return mergeMappedAddr(addrs, r.mapper.ExternalAddr())
}

func (r *realmServerRuntime) respond(ctx context.Context, ev *PunchEvent) {
	attempt := shortAttempt(ev.Nonce)
	peerAddrs, err := parseAddrPorts(ev.Addresses)
	if err != nil {
		xerrors.LogWarning(ctx, "[realm] invalid punch addresses: realm=", r.realmID,
			" attempt=", attempt, " err=", err)
		return
	}
	freshAddrs, stunErr := r.connectAddrs(ctx)
	if stunErr != nil {
		xerrors.LogWarning(ctx, "[realm] connect STUN failed; using last-known addresses: realm=", r.realmID,
			" attempt=", attempt, " err=", stunErr)
	}
	if sess := r.currentSession(); sess.id != "" && len(freshAddrs) > 0 {
		postCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		err := r.client.ConnectResponse(postCtx, r.realmID, sess.id, ev.Nonce, addrPortStrings(freshAddrs))
		cancel()
		if err != nil {
			xerrors.LogWarning(ctx, "[realm] connect-response post failed: realm=", r.realmID,
				" attempt=", attempt, " err=", err)
		}
	}
	xerrors.LogDebug(ctx, "[realm] punch response started: realm=", r.realmID,
		" attempt=", attempt, " candidates=", ev.Addresses)
	start := time.Now()
	result, err := r.puncher.Respond(ctx, ev.Nonce, freshAddrs, peerAddrs, ev.PunchMetadata, PunchConfig{
		Timeout: time.Duration(r.config.PunchTimeout),
		Family:  r.family,
	})
	if err != nil {
		xerrors.LogWarning(ctx, "[realm] punch failed: realm=", r.realmID, " attempt=", attempt, " err=", err)
		return
	}
	xerrors.LogDebug(ctx, "[realm] punch completed: realm=", r.realmID, " attempt=", attempt,
		" peer=", result.PeerAddr, " packet=", punchPacketTypeString(result.Packet.Type),
		" duration=", formatLogDuration(time.Since(start)))
}

func (r *realmServerRuntime) Close() error {
	r.cancel()
	sess := r.currentSession()
	if sess.id == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	xerrors.LogDebug(ctx, "[realm] deregister started: realm=", r.realmID)
	if err := r.client.Deregister(ctx, r.realmID, sess.id); err != nil {
		xerrors.LogWarning(ctx, "[realm] deregister failed: realm=", r.realmID, " err=", err)
		return err
	}
	xerrors.LogInfo(ctx, "[realm] deregistered: realm=", r.realmID)
	return nil
}

func (r *realmServerRuntime) setSession(sess realmSession) {
	r.mu.Lock()
	r.session = sess
	r.mu.Unlock()
}

func (r *realmServerRuntime) currentSession() realmSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.session
}

func (r *realmServerRuntime) refreshAddrs(ctx context.Context) ([]netip.AddrPort, bool, error) {
	return r.refreshAddrsWith(ctx, func(ctx context.Context, config STUNConfig) ([]netip.AddrPort, error) {
		return DiscoverWithDemux(ctx, r.punchConn, config)
	})
}

func (r *realmServerRuntime) refreshAddrsDirect(ctx context.Context) ([]netip.AddrPort, bool, error) {
	return r.refreshAddrsWith(ctx, func(ctx context.Context, config STUNConfig) ([]netip.AddrPort, error) {
		return Discover(ctx, r.punchConn.PacketConn, config)
	})
}

func (r *realmServerRuntime) refreshAddrsWith(ctx context.Context, discover func(context.Context, STUNConfig) ([]netip.AddrPort, error)) ([]netip.AddrPort, bool, error) {
	xerrors.LogDebug(ctx, "[realm] server STUN discovery started: realm=", r.realmID, " servers=", r.stunServers)
	start := time.Now()
	addrs, err := discover(ctx, STUNConfig{
		Servers: r.stunServers,
		Timeout: time.Duration(r.config.StunTimeout),
		Family:  r.family,
	})
	if err != nil {
		return nil, false, err
	}
	r.mu.Lock()
	changed := !slices.Equal(r.addrs, addrs)
	if changed {
		r.addrs = append([]netip.AddrPort(nil), addrs...)
	}
	r.addrsAt = time.Now()
	current := append([]netip.AddrPort(nil), r.addrs...)
	r.mu.Unlock()
	xerrors.LogDebug(ctx, "[realm] server STUN discovery completed: realm=", r.realmID,
		" addresses=", addrPortStrings(current), " changed=", changed,
		" duration=", formatLogDuration(time.Since(start)))
	return r.withMappedAddr(current), changed, nil
}

func (r *realmServerRuntime) currentAddrs() []netip.AddrPort {
	r.mu.Lock()
	addrs := append([]netip.AddrPort(nil), r.addrs...)
	r.mu.Unlock()
	return r.withMappedAddr(addrs)
}
