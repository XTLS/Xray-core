package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	goerrors "errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

const (
	// A session is dropped after this time if the client has not proven that it has the keys.
	unconfirmedAge = 10 * time.Second
	maxUnconfirmed = 1024
	// maxHandshakes limits how many handshakes are processed at the same time.
	maxHandshakes = 16

	sessionQueue = 1024 // datagrams waiting to be processed by a session
	maxEarly     = 64   // datagrams waiting for their stream to be opened
)

// User is a user of a server, who is identified by the key.
type User struct {
	Key  *encoding.Key
	Data any // for the Handler
}

// Handler is called for each stream that a user opens, in a goroutine of its own.
type Handler func(s *Stream, user *User, from net.Addr)

// ServerConfig configures a Server.
type ServerConfig struct {
	MTU     int // maximum size of a UDP payload, or zero for DefaultMTU
	Limiter *Limiter
	Handler Handler

	// Site is an HTTP/3 site, host:port. QUIC connections that do not come from a user are relayed to it, so
	// that the server looks like this site. If it is empty, it is the site that the clients of users pretend
	// to visit, at port 443.
	Site string
	// DialSite opens a UDP socket to a site. If it is nil nothing is relayed.
	DialSite func(ctx context.Context, site string) (net.Conn, error)
}

// Server serves all clients that send to one UDP socket.
type Server struct {
	config ServerConfig
	conn   net.PacketConn
	ports  []byte

	attempts   encoding.ReplayCache
	handshakes chan struct{}
	done       chan struct{}

	mu       sync.RWMutex
	users    []*User
	sessions map[uint32]*serverSession
	places   map[netip.AddrPort]*serverSession // by the address of the last packet
	muxes    map[muxID]*Mux

	looks looks
}

// muxID identifies a stream connection. It stays the same if the client continues with another session.
type muxID struct {
	user  *User
	token uint32
}

// serverSession is a session with a client. It has a goroutine that processes its packets.
type serverSession struct {
	*Session
	user  *User
	site  string // that the client pretends to visit
	since time.Time
	in    chan *incoming
	early []streamDatagram // datagrams that arrived before their stream connection was known
}

// incoming is a received datagram.
type incoming struct {
	b     [readBuffer]byte
	size  int
	from  net.Addr
	shown bool // already unmasked
}

// queue passes a datagram to the session. If the queue is full the datagram is lost, as it could be on the way
// here.
func (s *serverSession) queue(d *incoming) bool {
	select {
	case s.in <- d:
		return true
	default:
		return false
	}
}

var incomingPool = sync.Pool{New: func() any { return new(incoming) }}

// NewServer returns a server for a socket. It does nothing until Run is called.
func NewServer(conn net.PacketConn, config ServerConfig) *Server {
	if config.MTU == 0 {
		config.MTU = DefaultMTU
	}
	return &Server{
		config:     config,
		conn:       conn,
		ports:      binary.BigEndian.AppendUint16(nil, addrPort(conn.LocalAddr()).Port()),
		handshakes: make(chan struct{}, maxHandshakes),
		done:       make(chan struct{}),
		sessions:   make(map[uint32]*serverSession),
		places:     make(map[netip.AddrPort]*serverSession),
		muxes:      make(map[muxID]*Mux),
		looks:      looks{flights: make(map[string]*flight), visitors: make(map[netip.AddrPort]*siteVisitor)},
	}
}

// AddUser adds a user.
func (s *Server) AddUser(user *User) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users = append(slices.Clone(s.users), user)
}

// RemoveUser removes a user, and ends all of the user's sessions.
func (s *Server) RemoveUser(user *User) {
	s.mu.Lock()
	s.users = slices.DeleteFunc(slices.Clone(s.users), func(u *User) bool { return u == user })
	var muxes []*Mux
	for id, m := range s.muxes {
		if id.user == user {
			muxes = append(muxes, m)
		}
	}
	var sessions []*serverSession
	for _, session := range s.sessions {
		if session.user == user {
			sessions = append(sessions, session)
		}
	}
	s.mu.Unlock()
	for _, m := range muxes {
		m.close(errClosed)
	}
	for _, session := range sessions {
		session.close()
	}
}

// Run serves until the socket fails or Close is called.
func (s *Server) Run() error {
	go s.reap()
	d := incomingPool.Get().(*incoming)
	for failed := 0; ; {
		n, from, err := s.conn.ReadFrom(d.b[:])
		if err != nil {
			select {
			case <-s.done:
				return nil
			default:
			}
			// An unreachable client may cause an error, which must not affect the others.
			if failed++; failed > 100 || goerrors.Is(err, net.ErrClosed) || goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) {
				return err
			}
			time.Sleep(time.Millisecond)
			continue
		}
		failed = 0
		d.size, d.from, d.shown = n, from, false
		if s.dispatch(d) {
			d = incomingPool.Get().(*incoming)
		}
	}
}

// Close ends all sessions and tells the clients.
func (s *Server) Close() error {
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		return nil
	default:
	}
	close(s.done)
	var muxes []*Mux
	for _, m := range s.muxes {
		muxes = append(muxes, m)
	}
	var sessions []*serverSession
	for _, session := range s.sessions {
		sessions = append(sessions, session)
	}
	s.mu.Unlock()
	for _, m := range muxes {
		m.close(errClosed)
	}
	for _, session := range sessions {
		session.close()
	}
	s.looks.close()
	return s.conn.Close()
}

// dispatch passes a datagram to its session. It reports whether the buffer is still in use.
func (s *Server) dispatch(d *incoming) bool {
	b := d.b[:d.size]
	place := addrPort(d.from)
	s.mu.RLock()
	session := s.sessionOf(b, place)
	s.mu.RUnlock()
	if session != nil {
		return session.queue(d)
	}
	if stranger := s.looks.visitor(place); stranger != nil {
		stranger.toSite(b)
		return false
	}
	select {
	case s.handshakes <- struct{}{}:
		go func() {
			s.handshake(b, d.from)
			incomingPool.Put(d)
			<-s.handshakes
		}()
		return true
	default:
		return false
	}
}

// sessionOf returns the session of a datagram, or nil.
func (s *Server) sessionOf(b []byte, place netip.AddrPort) *serverSession {
	if len(b) < encoding.PacketOverhead {
		return nil
	}
	if last := s.places[place]; last != nil && last.owns(b) {
		return last
	}
	if session := s.sessions[binary.BigEndian.Uint32(b)]; session != nil && session.owns(b) {
		return session
	}
	for _, user := range s.users {
		for _, look := range [...]encoding.Look{encoding.LookObfs, encoding.LookQUIC} {
			if id, ok := user.Key.Peek(look, b); ok {
				if session := s.sessions[id]; session != nil && session.user == user && session.owns(b) {
					return session
				}
			}
		}
	}
	return nil
}

// owns reports whether a datagram seems to belong to the session.
func (s *serverSession) owns(b []byte) bool {
	id, ok := s.user.Key.Peek(s.look, b)
	return ok && id == s.crypto.ID
}

// handshake answers a handshake. The server does not react to anything that does not come from a user.
func (s *Server) handshake(b []byte, from net.Addr) {
	s.mu.RLock()
	users, crowded := s.users, len(s.sessions) > maxUnconfirmed && s.unconfirmed() > maxUnconfirmed
	s.mu.RUnlock()
	if crowded {
		return
	}
	if encoding.IsLong(b) {
		s.quicHandshake(users, b, from)
		return
	}
	look := encoding.LookNone
	if !encoding.IsInit(b) {
		// The first bytes show which key it was obfuscated with.
		i := slices.IndexFunc(users, func(u *User) bool { return u.Key.PeekInit(b) })
		if i < 0 {
			if encoding.IsOtherQUIC(b) {
				go s.relay([][]byte{bytes.Clone(b)}, "", from)
			}
			return
		}
		if look = encoding.LookObfs; encoding.IsRecord(b) {
			look = encoding.LookRecord
		}
		users = users[i : i+1]
		b, _ = users[0].Key.RevealHandshake(b)
	}
	keys := make([]*encoding.Key, len(users))
	for i, user := range users {
		keys[i] = user.Key
	}
	answer, crypto, which, err := encoding.Respond(keys, b, &s.attempts, time.Now())
	if err != nil {
		// A client may send the same handshake several times, each with another part of a key (section 3.7).
		// One of them is enough.
		if !goerrors.Is(err, encoding.ErrAuth) && !goerrors.Is(err, encoding.ErrReplay) {
			errors.LogInfoInner(context.Background(), err, "tsubasa: refused a handshake from ", from)
		}
		if answer != nil {
			s.conn.WriteTo(keys[which].HideHandshake(look, answer), from)
		}
		return
	}
	s.startSession(users[which], crypto, look, "", from, func() {
		s.conn.WriteTo(users[which].Key.HideHandshake(look, answer), from)
	})
}

func (s *Server) unconfirmed() (n int) {
	for _, session := range s.sessions {
		if !session.isReady() {
			n++
		}
	}
	return n
}

// startSession starts a session, and then answers the handshake.
func (s *Server) startSession(user *User, crypto *encoding.Session, look encoding.Look, site string, from net.Addr, answer func()) {
	inner, err := newSession(crypto, sessionConfig{
		look:    look,
		mtu:     s.config.MTU,
		limiter: s.config.Limiter,
		addr:    from,
		ports:   s.ports,
		write:   func(_ uint8, addr net.Addr, b []byte) { s.conn.WriteTo(b, addr) },
	})
	if err != nil {
		return
	}
	session := &serverSession{Session: inner, user: user, site: site, since: time.Now(), in: make(chan *incoming, sessionQueue)}
	inner.deliver = func(_ *Session, path uint8, token uint32, packet []byte, now time.Time) {
		s.deliver(session, path, token, packet, now)
	}
	inner.deliverDatagram = func(_ *Session, d streamDatagram, now time.Time) { s.deliverDatagram(session, d, now) }

	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		return
	default:
	}
	if s.sessions[crypto.ID] != nil || !slices.Contains(s.users, user) {
		s.mu.Unlock()
		return
	}
	s.sessions[crypto.ID] = session
	s.places[addrPort(from)] = session
	s.mu.Unlock()
	go s.serve(session)
	answer()
}

// serve processes the packets of a session until it ends.
func (s *Server) serve(session *serverSession) {
	place := addrPort(session.active.addr)
	for {
		select {
		case <-session.closed:
			s.removeSession(session)
			return
		case d := <-session.in:
			b, ok := d.b[:d.size], true
			if !d.shown {
				b, ok = session.user.Key.Reveal(session.look, false, b)
			}
			if ok && session.receive(b, d.from, time.Now()) {
				if now := addrPort(d.from); now != place {
					place = now
					s.mu.Lock()
					s.places[place] = session
					s.mu.Unlock()
				}
			}
			incomingPool.Put(d)
		}
	}
}

func (s *Server) removeSession(session *serverSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, session.crypto.ID)
	for place, at := range s.places {
		if at == session {
			delete(s.places, place)
		}
	}
}

// deliver passes a stream layer packet to its stream connection, and creates that if the packet may be the
// first one.
func (s *Server) deliver(session *serverSession, path uint8, token uint32, packet []byte, now time.Time) {
	id := muxID{session.user, token}
	s.mu.RLock()
	m := s.muxes[id]
	s.mu.RUnlock()
	if m == nil {
		var p encoding.MuxPacket
		if encoding.ParseMuxPacket(packet, &p) != nil || p.IsOnlyGone() {
			return
		}
		if !p.MayStart() {
			// The server has already closed this connection, or has never known it.
			session.packet(token, encoding.AppendStatus(nil, []byte{encoding.MuxGone}), false, now).send()
			return
		}
		if m = s.newMux(id, session); m == nil {
			return
		}
	}
	if m.current() != session.Session {
		m.switchSession(session.Session)
	}
	m.receive(path, packet, now)
	early := session.early
	session.early = nil
	for _, d := range early {
		s.deliverDatagram(session, d, now)
	}
}

// deliverDatagram passes a datagram to its stream connection, or keeps it for a while if that is not known
// yet.
func (s *Server) deliverDatagram(session *serverSession, d streamDatagram, now time.Time) {
	s.mu.RLock()
	m := s.muxes[muxID{session.user, d.token}]
	s.mu.RUnlock()
	if m != nil {
		m.receiveDatagram(d.stream, d.b, now)
	} else if len(session.early) < maxEarly {
		d.b = bytes.Clone(d.b)
		session.early = append(session.early, d)
	}
}

func (s *Server) newMux(id muxID, session *serverSession) *Mux {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return nil
	default:
	}
	if m := s.muxes[id]; m != nil {
		return m
	}
	m := newMux(id.token, false, session.Session)
	m.accept = func(stream *Stream) { go s.config.Handler(stream, id.user, m.session.address()) }
	s.muxes[id] = m
	go m.run()
	go func() {
		<-m.done
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.muxes, id)
	}()
	return m
}

// address returns the current address of the client.
func (s *Session) address() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active.addr
}

// reap drops sessions that have been silent for too long.
func (s *Server) reap() {
	ticker := time.NewTicker(unconfirmedAge / 2)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
		}
		now := time.Now()
		s.mu.RLock()
		var over []*serverSession
		for _, session := range s.sessions {
			if session.silence(now) > idleTimeout || !session.isReady() && now.Sub(session.since) > unconfirmedAge {
				over = append(over, session)
			}
		}
		s.mu.RUnlock()
		for _, session := range over {
			session.mu.Lock()
			session.shutdown()
			session.mu.Unlock()
		}
		s.looks.reap(now)
	}
}
