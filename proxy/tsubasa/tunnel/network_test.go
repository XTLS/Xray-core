package tunnel

import (
	"container/heap"
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

// way describes one direction of a network.
type way struct {
	delay  time.Duration
	jitter time.Duration // additional delay of one in twenty datagrams
	loss   float64
	rate   float64 // bytes per second, 0 for unlimited
	queue  int     // size of the queue in bytes
	mtu    int     // maximum size of a datagram, 0 for unlimited
}

// link emulates one direction of a network.
type link struct {
	mu     sync.Mutex
	way    way
	freeAt time.Time
	queue  parcels
	news   chan struct{}
	counts counts
}

// counts are statistics of the datagrams sent.
type counts struct{ sent, lost, dropped, bytes int }

func (l *link) count() counts {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.counts
}

// parcel is a datagram in flight. client is the address of the client that sent it or receives it.
type parcel struct {
	b      []byte
	client net.Addr
	at     time.Time
	number int
}

type parcels []parcel

func (p parcels) Len() int      { return len(p) }
func (p parcels) Swap(i, j int) { p[i], p[j] = p[j], p[i] }
func (p parcels) Less(i, j int) bool {
	return p[i].at.Before(p[j].at) || p[i].at.Equal(p[j].at) && p[i].number < p[j].number
}
func (p *parcels) Push(x any) { *p = append(*p, x.(parcel)) }
func (p *parcels) Pop() any {
	last := (*p)[len(*p)-1]
	*p = (*p)[:len(*p)-1]
	return last
}

// run delivers datagrams when they are due.
func (l *link) run(done <-chan struct{}, deliver func(parcel)) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		l.mu.Lock()
		now := time.Now()
		for len(l.queue) > 0 && !l.queue[0].at.After(now) {
			p := heap.Pop(&l.queue).(parcel)
			l.mu.Unlock()
			deliver(p)
			l.mu.Lock()
		}
		if len(l.queue) > 0 {
			timer.Reset(l.queue[0].at.Sub(now))
		}
		l.mu.Unlock()
		select {
		case <-done:
			return
		case <-l.news:
		case <-timer.C:
		}
	}
}

func (l *link) send(b []byte, client net.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts.sent++
	l.counts.bytes += len(b)
	at := time.Now()
	if l.way.mtu > 0 && len(b) > l.way.mtu {
		l.counts.dropped++
		return
	}
	if l.way.rate > 0 {
		l.freeAt = later(l.freeAt, at)
		if l.freeAt.Sub(at).Seconds()*l.way.rate > float64(l.way.queue) {
			l.counts.dropped++
			return
		}
		l.freeAt = l.freeAt.Add(time.Duration(float64(len(b)+ipHeaders) / l.way.rate * float64(time.Second)))
		at = l.freeAt
	}
	if rand.Float64() < l.way.loss {
		l.counts.lost++
		return
	}
	at = at.Add(l.way.delay)
	if l.way.jitter > 0 && rand.IntN(20) == 0 {
		at = at.Add(rand.N(l.way.jitter))
	}
	heap.Push(&l.queue, parcel{append([]byte(nil), b...), client, at, l.counts.sent})
	select {
	case l.news <- struct{}{}:
	default:
	}
}

func (l *link) change(change func(*way)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	change(&l.way)
}

// network connects a server with any number of clients.
type network struct {
	up, down link
	done     chan struct{}

	mu      sync.Mutex
	server  *fakePacketConn
	clients map[string]*fakeConn
	ports   int
}

type fakePacketConn struct {
	net.PacketConn
	n      *network
	in     chan parcel
	closed chan struct{}
	once   sync.Once
}

type fakeConn struct {
	net.Conn
	n      *network
	addr   net.Addr // as seen by the server
	in     chan parcel
	closed chan struct{}
	once   sync.Once
	cut    atomic.Bool
	seen   atomic.Pointer[func(size int)] // called with the size of each datagram received
}

func newNetwork(t *testing.T, up, down way) *network {
	n := &network{done: make(chan struct{}), clients: make(map[string]*fakeConn)}
	n.up = link{way: up, news: make(chan struct{}, 1)}
	n.down = link{way: down, news: make(chan struct{}, 1)}
	go n.up.run(n.done, func(p parcel) {
		n.mu.Lock()
		s := n.server
		n.mu.Unlock()
		if s != nil {
			s.in <- p
		}
	})
	go n.down.run(n.done, func(p parcel) {
		n.mu.Lock()
		c := n.clients[p.client.String()]
		n.mu.Unlock()
		if c != nil && !c.cut.Load() {
			c.in <- p
		}
	})
	t.Cleanup(func() { close(n.done) })
	return n
}

// listen returns a socket for a server, and replaces the previous one.
func (n *network) listen() *fakePacketConn {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.server = &fakePacketConn{n: n, in: make(chan parcel, 1<<16), closed: make(chan struct{})}
	return n.server
}

func (c *fakePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-c.in:
		return copy(b, p.b), p.client, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *fakePacketConn) WriteTo(b []byte, to net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
		c.n.down.send(b, to)
		return len(b), nil
	}
}

func (c *fakePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 15300}
}

func (c *fakePacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// used returns how many addresses clients have used so far.
func (n *network) used() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ports
}

func (n *network) address() net.Addr {
	n.ports++
	return &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 40000 + n.ports}
}

func (n *network) dial(context.Context) (net.Conn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := &fakeConn{n: n, addr: n.address(), in: make(chan parcel, 1<<16), closed: make(chan struct{})}
	n.clients[c.addr.String()] = c
	return c, nil
}

// cut stops the traffic of all existing client sockets.
func (n *network) cut() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.clients {
		c.cut.Store(true)
	}
}

// move changes the addresses of all clients, as seen by the server. Datagrams to the old addresses are lost.
func (n *network) move() {
	n.mu.Lock()
	defer n.mu.Unlock()
	clients := make(map[string]*fakeConn)
	for _, c := range n.clients {
		c.addr = n.address()
		clients[c.addr.String()] = c
	}
	n.clients = clients
}

func (c *fakeConn) Read(b []byte) (int, error) {
	select {
	case p := <-c.in:
		if seen := c.seen.Load(); seen != nil {
			(*seen)(len(p.b))
		}
		return copy(b, p.b), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *fakeConn) Write(b []byte) (int, error) {
	c.n.mu.Lock()
	addr := c.addr
	c.n.mu.Unlock()
	if !c.cut.Load() {
		c.n.up.send(b, addr)
	}
	return len(b), nil
}

func (c *fakeConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.n.mu.Lock()
		delete(c.n.clients, c.addr.String())
		c.n.mu.Unlock()
	})
	return nil
}

type noLog struct{}

func (noLog) Handle(log.Message) {}

func TestMain(m *testing.M) {
	log.RegisterHandler(noLog{}) // the default handler has a goroutine that would block the clock of synctest
	m.Run()
}

// Deriving a key takes a while, so this is done only once.
var (
	testKey  = sync.OnceValue(func() *encoding.Key { return encoding.NewKey("a password") })
	otherKey = sync.OnceValue(func() *encoding.Key { return encoding.NewKey("another password") })
)

// test runs a test with the virtual clock of synctest.
func test(t *testing.T, f func(t *testing.T)) {
	t.Parallel()
	testKey()
	otherKey()
	synctest.Test(t, f)
}

// serve runs a server with two users, and returns it and one of the users.
func serve(t *testing.T, n *network, config ServerConfig) (*Server, *User) {
	s := NewServer(n.listen(), config)
	user := &User{Key: testKey(), Data: "user"}
	s.AddUser(&User{Key: otherKey(), Data: "other"})
	s.AddUser(user)
	go s.Run()
	t.Cleanup(func() { s.Close() })
	return s, user
}

// connect creates a client. config overrides the defaults.
func connect(t *testing.T, n *network, config ClientConfig) *Client {
	if config.Key == nil {
		config.Key = testKey()
	}
	if config.Look == encoding.LookQUIC {
		config.ServerName = "www.example.com"
	}
	config.Dial = n.dial
	c := NewClient(context.Background(), config)
	t.Cleanup(func() { c.Close() })
	return c
}
