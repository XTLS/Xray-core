package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	goerrors "errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

const (
	handshakeTimeout = 5 * time.Second
	exchangeTimeout  = 8 * time.Second
	// If a handshake is not answered another one follows after retryEvery, or after twice that time once a
	// second has passed. With the QUIC look the first retry is after lookRetry, and the interval doubles each
	// time, as with a browser.
	retryEvery = 250 * time.Millisecond
	lookRetry  = 300 * time.Millisecond

	// A client closes a connection without open streams after this time, which is before the server does it.
	clientIdle = 90 * time.Second
	// maxSilence is how long a client keeps trying to reconnect.
	maxSilence = 20 * time.Second

	readBuffer = 2048
)

var errNoAnswer = errors.New("tsubasa: no answer from the server. If it is reachable, the password is wrong or the clocks differ by more than 2 minutes")

// ClientConfig configures a Client.
type ClientConfig struct {
	Key        *encoding.Key
	Look       encoding.Look
	ServerName string // the site that the QUIC look pretends to visit
	MTU        int    // maximum size of a UDP payload, or zero for DefaultMTU
	Limiter    *Limiter

	// Dial opens a socket to the server, which has to preserve datagram boundaries.
	Dial func(context.Context) (net.Conn, error)
}

// Client opens streams at a server. It connects when there is a need to.
type Client struct {
	config ClientConfig
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	mux     *Mux
	dialing *dialing
	token   byte
}

// dialing is a connection that is being made. Everybody who needs one waits for the same.
type dialing struct {
	done chan struct{}
	mux  *Mux
	err  error
}

// NewClient returns a client that works until ctx is done or Close is called.
func NewClient(ctx context.Context, config ClientConfig) *Client {
	if config.MTU == 0 {
		config.MTU = DefaultMTU
	}
	c := &Client{config: config}
	c.ctx, c.cancel = context.WithCancel(ctx)
	context.AfterFunc(c.ctx, c.closeMux)
	return c
}

// Close ends all streams.
func (c *Client) Close() error {
	c.cancel()
	return nil
}

func (c *Client) closeMux() {
	c.mu.Lock()
	m := c.mux
	c.mu.Unlock()
	if m != nil {
		m.close(errClosed)
	}
}

// Open opens a stream to a target, host:port. The server learns of it when the first data is written, or by
// Stream.Start.
func (c *Client) Open(ctx context.Context, target string) (*Stream, error) {
	return c.open(ctx, target)
}

// OpenFlow opens a flow of datagrams to a target.
func (c *Client) OpenFlow(ctx context.Context, target string) (*Stream, error) {
	return c.open(ctx, datagramPrefix+target)
}

func (c *Client) open(ctx context.Context, target string) (s *Stream, err error) {
	for range 2 { // the connection may just have ended
		var m *Mux
		if m, err = c.connection(ctx); err != nil {
			return nil, err
		}
		if s, err = m.openStream(target); err == nil {
			return s, nil
		}
	}
	return nil, err
}

// connection returns the client's connection, and makes one if necessary.
func (c *Client) connection(ctx context.Context) (*Mux, error) {
	c.mu.Lock()
	if err := c.ctx.Err(); err != nil {
		c.mu.Unlock()
		return nil, errClosed
	}
	if c.mux != nil && !c.mux.ended() {
		m := c.mux
		c.mu.Unlock()
		return m, nil
	}
	d := c.dialing
	if d == nil {
		d = &dialing{done: make(chan struct{})}
		c.dialing = d
		// Others will use the connection too, so it must not end with the context of the first.
		go c.dial(context.WithoutCancel(ctx), d)
	}
	c.mu.Unlock()
	select {
	case <-d.done:
		return d.mux, d.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) dial(ctx context.Context, d *dialing) {
	s, err := c.connect(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(d.done)
	c.dialing = nil
	if err == nil && c.ctx.Err() != nil {
		s.close()
		err = errClosed
	}
	if err != nil {
		d.err = err
		return
	}
	// Most packets have only the last byte of the token, so it is different for each connection.
	c.token++
	var token [4]byte
	common.Must2(rand.Read(token[:]))
	token[0], token[3] = token[0]|0x80, c.token
	m := newMux(binary.BigEndian.Uint32(token[:]), true, s)
	m.reconnect = func() { c.reconnect(ctx, m) }
	c.mux, d.mux = m, m
	go m.run()
	go c.watch(m)
}

// watch closes a connection that has had no open streams for a while.
func (c *Client) watch(m *Mux) {
	ticker := time.NewTicker(clientIdle / 9)
	defer ticker.Stop()
	rested := time.Now()
	for {
		select {
		case <-m.done:
			m.current().close()
			return
		case <-m.current().closed:
			// The server has ended the session, and with that all streams. The next stream gets a new
			// connection.
			if m.current().isClosed() {
				m.close(errGone)
			}
		case <-ticker.C:
			if !m.idle() {
				rested = time.Now()
			} else if time.Since(rested) >= clientIdle {
				c.mu.Lock()
				if m.idle() { // no new streams are possible now, because c.mu is locked
					if c.mux == m {
						c.mux = nil
					}
					m.close(errClosed)
				}
				c.mu.Unlock()
			}
		}
	}
}

// reconnect makes a new session for a connection whose session has fallen silent. The address of the client
// may have changed, or the server may have forgotten the session.
func (c *Client) reconnect(ctx context.Context, m *Mux) {
	silent := m.silence()
	s, err := c.connect(ctx)
	if err != nil {
		if silent > maxSilence {
			m.close(errIdle)
		}
		m.reconnectFailed()
		return
	}
	if m.ended() {
		s.close()
		return
	}
	old := m.current()
	m.switchSession(s)
	old.close()
	errors.LogInfo(ctx, "tsubasa: reconnected, because the session had fallen silent")
}

// connect makes a session.
func (c *Client) connect(ctx context.Context) (*Session, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout+exchangeTimeout)
	defer cancel()
	defer context.AfterFunc(c.ctx, cancel)()
	conn, err := c.config.Dial(ctx)
	if err != nil {
		return nil, err
	}
	w := newWire(conn)
	s, err := c.handshake(ctx, w)
	if err != nil {
		w.Close()
		return nil, err
	}
	go func() {
		<-s.closed
		w.Close()
	}()
	select {
	case <-s.ready:
		return s, nil
	case <-s.closed:
		err = errSessionClosed
	case <-ctx.Done():
		err = errors.New("tsubasa: the key exchange was not answered").Base(ctx.Err())
	}
	s.mu.Lock()
	s.shutdown()
	s.mu.Unlock()
	return nil, err
}

// handshake makes a session by sending handshakes until one is answered. The answer to any of them will do.
func (c *Client) handshake(ctx context.Context, w *wire) (*Session, error) {
	config := sessionConfig{
		look:    c.config.Look,
		client:  true,
		mtu:     c.config.MTU,
		limiter: c.config.Limiter,
		write:   func(_ uint8, _ net.Addr, b []byte) { w.Write(b) },

		deliver:         c.deliver,
		deliverDatagram: c.deliverDatagram,
	}
	key := c.config.Key
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if config.look == encoding.LookQUIC {
		return c.lookHandshake(ctx, w, config)
	}

	type attempt struct {
		*encoding.Initiator
		at time.Time
	}
	var attempts []attempt
	for {
		initiator, err := encoding.NewInitiator(key)
		if err != nil {
			return nil, err
		}
		now := time.Now()
		attempts = append(attempts, attempt{initiator, now})
		if _, err := w.Write(key.HideHandshake(config.look, initiator.Init(now))); err != nil {
			return nil, errors.New("tsubasa: failed to send a handshake").Base(err)
		}
		wait := retryEvery
		if len(attempts) > 4 {
			wait *= 2
		}
		retry := time.NewTimer(wait)
		for answered := true; answered; {
			select {
			case <-ctx.Done():
				retry.Stop()
				return nil, errNoAnswer
			case <-w.done:
				retry.Stop()
				return nil, errors.New("tsubasa: failed to receive").Base(w.err)
			case <-retry.C:
				answered = false
			case b := <-w.early:
				if config.look != encoding.LookNone {
					var ok bool
					if b, ok = key.RevealHandshake(b); !ok {
						continue
					}
				}
				now := time.Now()
				for _, a := range attempts {
					crypto, err := a.Finish(b, now)
					if goerrors.Is(err, encoding.ErrAuth) || goerrors.Is(err, encoding.ErrShort) {
						continue
					}
					retry.Stop()
					if err != nil {
						return nil, err
					}
					config.rtt = now.Sub(a.at)
					return c.startSession(w, crypto, config)
				}
			}
		}
	}
}

// lookHandshake is like handshake, but with the QUIC look. It repeats the same hello in new packets, like a
// browser.
func (c *Client) lookHandshake(ctx context.Context, w *wire, config sessionConfig) (*Session, error) {
	initiator, err := encoding.NewLookInitiator(c.config.Key, c.config.ServerName, time.Now())
	if err != nil {
		return nil, err
	}
	wait := lookRetry
	for {
		at := time.Now()
		for _, b := range initiator.Flight() {
			if _, err := w.Write(b); err != nil {
				return nil, errors.New("tsubasa: failed to send a handshake").Base(err)
			}
		}
		retry := time.NewTimer(wait)
		wait *= 2
		for answered := true; answered; {
			select {
			case <-ctx.Done():
				retry.Stop()
				return nil, errNoAnswer
			case <-w.done:
				retry.Stop()
				return nil, errors.New("tsubasa: failed to receive").Base(w.err)
			case <-retry.C:
				answered = false
			case b := <-w.early:
				crypto, err := initiator.Receive(b, time.Now())
				if err != nil {
					retry.Stop()
					return nil, err
				}
				if crypto == nil {
					continue
				}
				retry.Stop()
				config.rtt = time.Since(at)
				for _, b := range initiator.Finish() {
					w.Write(b)
				}
				return c.startSession(w, crypto, config)
			}
		}
	}
}

// startSession passes everything that arrives on a socket to a new session from now on.
func (c *Client) startSession(w *wire, crypto *encoding.Session, config sessionConfig) (*Session, error) {
	s, err := newSession(crypto, config)
	if err != nil {
		return nil, err
	}
	key := c.config.Key
	take := func(b []byte) {
		if b, ok := key.Reveal(config.look, true, b); ok {
			s.receive(b, nil, time.Now())
		}
	}
	w.take.Store(&take)
	return s, nil
}

func (c *Client) deliver(_ *Session, path uint8, token uint32, packet []byte, now time.Time) {
	if m := c.muxOf(token); m != nil {
		m.receive(path, packet, now)
	}
}

func (c *Client) deliverDatagram(_ *Session, d streamDatagram, now time.Time) {
	if m := c.muxOf(d.token); m != nil {
		m.receiveDatagram(d.stream, d.b, now)
	}
}

// muxOf returns the client's connection if it has the given token.
func (c *Client) muxOf(token uint32) *Mux {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mux == nil || c.mux.token != token {
		return nil
	}
	return c.mux
}

// wire is the socket of a client. Until there is a session, received datagrams are kept in early for the
// handshake.
type wire struct {
	net.Conn
	early chan []byte
	take  atomic.Pointer[func([]byte)]
	done  chan struct{}
	err   error
}

func newWire(conn net.Conn) *wire {
	w := &wire{Conn: conn, early: make(chan []byte, 16), done: make(chan struct{})}
	go w.read()
	return w
}

func (w *wire) read() {
	defer close(w.done)
	b := make([]byte, readBuffer)
	for failed := 0; ; {
		n, err := w.Conn.Read(b)
		if err != nil {
			// The server may only be unreachable for a moment, which does not justify giving up the socket.
			if failed++; failed > 100 || goerrors.Is(err, net.ErrClosed) || goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) {
				w.err = err
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		failed = 0
		if take := w.take.Load(); take != nil {
			(*take)(b[:n])
			continue
		}
		select {
		case w.early <- append([]byte(nil), b[:n]...):
		default:
		}
	}
}
