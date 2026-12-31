package tunnel

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

// The server's side of the QUIC look (section 8). It answers the handshakes of its users. All other QUIC
// connections are relayed to a real HTTP/3 site, and see its certificate.

const (
	flightAge  = 10 * time.Second
	maxFlights = 1024

	visitorAge  = 60 * time.Second
	maxVisitors = 256
	maxDialing  = 32
	// maxAmplification is how many times more bytes may be sent to an address than have come from it, until
	// the address is validated (RFC 9000, section 8.1).
	maxAmplification = 3
)

type looks struct {
	mu       sync.Mutex
	flights  map[string]*flight // by the address and the destination connection ID
	visitors map[netip.AddrPort]*siteVisitor
	dialing  int // how many sites are being dialed
	closed   bool
}

// flight is what has arrived of a client's first flight.
type flight struct {
	mu       sync.Mutex
	hello    *encoding.LookFlight
	at       time.Time
	came     [][]byte // until it is known whether it is a user's
	received int
	sent     int
	answer   [][]byte
	over     bool // ignore everything else that arrives
}

// quicHandshake handles a datagram that starts with a long header packet of QUIC.
func (s *Server) quicHandshake(users []*User, b []byte, from net.Addr) {
	now := time.Now()
	s.receiveEarly(users, b, from)

	l := &s.looks
	id, initial := encoding.FlightID(b)
	l.mu.Lock()
	if !initial || l.closed {
		l.mu.Unlock()
		return // the end of a user's handshake, which is not needed
	}
	name := addrPort(from).String() + id
	f := l.flights[name]
	if f == nil {
		if len(l.flights) >= maxFlights {
			l.mu.Unlock()
			return
		}
		f = &flight{hello: encoding.NewLookFlight(id), at: now}
		l.flights[name] = f
	}
	l.mu.Unlock()

	f.mu.Lock()
	defer f.mu.Unlock()
	f.received += len(b)
	if f.over || f.answer != nil {
		if !f.over {
			f.send(s.conn, from) // the answer may have been lost
		}
		return
	}
	f.came = append(f.came, append([]byte(nil), b...))
	f.hello.Add(b)
	keys := make([]*encoding.Key, len(users))
	for i, user := range users {
		keys[i] = user.Key
	}
	opening, which, err := f.hello.Open(keys, &s.attempts, now)
	switch {
	case err != nil:
		f.over = true
		if err != encoding.ErrAuth {
			errors.LogInfoInner(context.Background(), err, "tsubasa: refused a handshake from ", from)
		}
		go s.relay(f.came, f.hello.ServerName(), from)
		f.came = nil
	case opening != nil:
		f.came = nil
		s.acceptUser(f, opening, users[which], from, now)
	case len(f.came) > 16:
		f.over, f.came = true, nil
	}
}

func (f *flight) send(conn net.PacketConn, to net.Addr) {
	for _, b := range f.answer {
		if f.sent+len(b) > maxAmplification*f.received {
			return
		}
		f.sent += len(b)
		conn.WriteTo(b, to)
	}
}

// acceptUser answers the hello of a user.
func (s *Server) acceptUser(f *flight, opening *encoding.LookOpening, user *User, from net.Addr, now time.Time) {
	known := false
	if j := opening.Join; j != nil {
		s.mu.RLock()
		session := s.sessions[j.Session]
		known = session != nil && session.user == user && session.look == encoding.LookQUIC
		s.mu.RUnlock()
	}
	answer, crypto, err := f.hello.Answer(opening, known, now)
	if err != nil {
		f.over = true
		errors.LogInfoInner(context.Background(), err, "tsubasa: failed to answer a handshake from ", from)
		return
	}
	f.answer = answer
	if crypto == nil {
		f.send(s.conn, from) // The hello is for another path of an existing session. The path is used from the next packet of the session on.
		return
	}
	s.startSession(user, crypto, encoding.LookQUIC, opening.ServerName, from, func() { f.send(s.conn, from) })
}

// receiveEarly handles session packets that were sent right after a hello, without waiting for the answer.
func (s *Server) receiveEarly(users []*User, b []byte, from net.Addr) {
	for _, packet := range encoding.Early(b) {
		for _, user := range users {
			d := incomingPool.Get().(*incoming)
			d.size, d.from, d.shown = copy(d.b[:], packet), from, true
			id := user.Key.RevealEarly(d.b[:d.size])
			s.mu.RLock()
			session := s.sessions[id]
			s.mu.RUnlock()
			if session != nil && session.user == user && session.look == encoding.LookQUIC && session.queue(d) {
				break
			}
			incomingPool.Put(d)
		}
	}
}

// siteFor returns the site to relay a visitor to who asks for a server name. If none is configured it is that
// name if a user pretends to visit it too, or else the one of the oldest session.
func (s *Server) siteFor(name string) string {
	if s.config.Site != "" {
		return s.config.Site
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var oldest *serverSession
	for _, session := range s.sessions {
		if session.site == "" {
			continue
		}
		if session.site == name {
			return net.JoinHostPort(name, "443")
		}
		if oldest == nil || session.since.Before(oldest.since) {
			oldest = session
		}
	}
	if oldest == nil {
		return ""
	}
	return net.JoinHostPort(oldest.site, "443")
}

// siteVisitor is a QUIC client that is not a user, and is relayed to a site.
type siteVisitor struct {
	from net.Addr
	site net.Conn
	conn net.PacketConn

	mu            sync.Mutex
	at            time.Time
	received      int
	sent          int
	withheld      bool            // the site has sent more than was allowed to be relayed
	validated     bool            // the visitor has proven to receive packets at that address
	connectionIDs map[string]bool // seen in packets; true for those chosen by the site, and not used by the visitor before
}

// relay passes the datagrams of a visitor to a site, and the answers back.
func (s *Server) relay(came [][]byte, name string, from net.Addr) {
	site := s.siteFor(name)
	if site == "" || s.config.DialSite == nil {
		return
	}
	l := &s.looks
	l.mu.Lock()
	if l.closed || l.dialing >= maxDialing {
		l.mu.Unlock()
		return
	}
	l.dialing++
	l.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	conn, err := s.config.DialSite(ctx, site)
	l.mu.Lock()
	l.dialing--
	l.mu.Unlock()
	if err != nil {
		errors.LogInfoInner(ctx, err, "tsubasa: failed to reach the site ", site)
		return
	}
	w := &siteVisitor{from: from, site: conn, conn: s.conn, at: time.Now(), connectionIDs: make(map[string]bool)}
	place := addrPort(from)
	l.mu.Lock()
	if l.closed || l.visitors[place] != nil || len(l.visitors) >= maxVisitors {
		l.mu.Unlock()
		conn.Close()
		return
	}
	l.visitors[place] = w
	l.mu.Unlock()
	for _, b := range came {
		w.toSite(b)
	}
	go func() {
		w.fromSite()
		conn.Close()
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.visitors[place] == w {
			delete(l.visitors, place)
		}
	}()
}

// visitor returns the visitor with that address, or nil.
func (l *looks) visitor(place netip.AddrPort) *siteVisitor {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.visitors[place]
}

// toSite relays a datagram of the visitor to the site.
func (w *siteVisitor) toSite(b []byte) {
	w.mu.Lock()
	w.at = time.Now()
	w.received += len(b)
	if !w.validated {
		// A visitor that uses a connection ID chosen by the site has received it from there. A Handshake
		// packet proves the same, but only the site can tell whether it is genuine. If the site has respected
		// the limit so far, it will also do so in case it is not.
		w.validated = !w.withheld && encoding.HasHandshakePacket(b)
		for id, news := range w.connectionIDs {
			if news && encoding.HasDestination(b, id) {
				w.validated = true
			}
		}
		if id, ok := encoding.Destination(b); ok {
			if _, known := w.connectionIDs[id]; !known && len(w.connectionIDs) < 16 {
				w.connectionIDs[id] = false
			}
		}
	}
	w.mu.Unlock()
	w.site.Write(b)
}

func (w *siteVisitor) fromSite() {
	b := make([]byte, readBuffer)
	for {
		n, err := w.site.Read(b)
		if err != nil {
			return
		}
		w.mu.Lock()
		if !w.validated {
			if id, ok := encoding.Source(b[:n]); ok && len(id) >= 8 && len(w.connectionIDs) < 16 {
				if _, known := w.connectionIDs[id]; !known {
					w.connectionIDs[id] = true
				}
			}
		}
		allowed := w.validated || w.sent+n <= maxAmplification*w.received
		if allowed {
			w.sent += n
		} else {
			w.withheld = true
		}
		w.mu.Unlock()
		if allowed {
			w.conn.WriteTo(b[:n], w.from)
		}
	}
}

func (l *looks) reap(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for name, f := range l.flights {
		if now.Sub(f.at) > flightAge {
			delete(l.flights, name)
		}
	}
	for place, w := range l.visitors {
		w.mu.Lock()
		if now.Sub(w.at) > visitorAge {
			w.site.Close()
			delete(l.visitors, place)
		}
		w.mu.Unlock()
	}
}

func (l *looks) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for _, w := range l.visitors {
		w.site.Close()
	}
}
