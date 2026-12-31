package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
)

const mbit = 1e6 / 8 // bytes per second

func random(size int) []byte {
	b := make([]byte, size)
	rand.Read(b)
	return b
}

func echo(s *Stream, _ *User, _ net.Addr) {
	if err := buf.Copy(s, s); err != nil {
		s.Abort()
		return
	}
	s.CloseWrite()
}

// send returns a handler that reads a stream to its end, and then answers with data.
func send(data []byte) Handler {
	return func(s *Stream, _ *User, _ net.Addr) {
		if _, err := readAll(s); err != nil {
			return
		}
		s.WriteMultiBuffer(buf.MergeBytes(nil, data))
		s.CloseWrite()
	}
}

func open(t *testing.T, c *Client, target string) *Stream {
	t.Helper()
	s, err := c.Open(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func write(t *testing.T, s *Stream, b []byte) {
	t.Helper()
	mb := buf.MergeBytes(nil, b)
	if s.IsFlow() {
		mb = buf.MultiBuffer{buf.FromBytes(bytes.Clone(b))}
	}
	if err := s.WriteMultiBuffer(mb); err != nil {
		t.Error(err)
	}
}

func readAll(s *Stream) ([]byte, error) {
	var all []byte
	for {
		mb, err := s.ReadMultiBuffer()
		for _, b := range mb {
			all = append(all, b.Bytes()...)
		}
		buf.ReleaseMulti(mb)
		if err == io.EOF {
			return all, nil
		}
		if err != nil {
			return all, err
		}
	}
}

// ask sends a message to a target and checks the answer.
func ask(t *testing.T, c *Client, target string, message, answer []byte) {
	t.Helper()
	s := open(t, c, target)
	write(t, s, message)
	s.CloseWrite()
	if got, err := readAll(s); err != nil || !bytes.Equal(got, answer) {
		t.Errorf("received %d of %d bytes: %v", len(got), len(answer), err)
	}
}

var short = way{delay: 10 * time.Millisecond}

func TestEcho(t *testing.T) {
	for _, look := range []encoding.Look{encoding.LookNone, encoding.LookObfs, encoding.LookRecord, encoding.LookQUIC} {
		t.Run(fmt.Sprint(look), func(t *testing.T) {
			test(t, func(t *testing.T) {
				n := newNetwork(t, short, short)
				_, user := serve(t, n, ServerConfig{Handler: func(s *Stream, u *User, from net.Addr) {
					if s.Target() != "example.com:80" || s.IsFlow() || u.Data != "user" || from == nil {
						t.Errorf("unexpected stream of %v from %v to %v", u.Data, from, s.Target())
					}
					echo(s, u, from)
				}})
				c := connect(t, n, ClientConfig{Key: user.Key, Look: look})
				message := random(100_000)
				ask(t, c, "example.com:80", message, message)
			})
		})
	}
}

func TestTransfer(t *testing.T) {
	for _, one := range []struct {
		rate  float64 // Mbit/s
		queue int
		size  int
		loss  float64
		share float64 // minimum share of the rate that has to be reached
		bytes float64 // maximum number of bytes on the wire for each byte
	}{
		{100, 1 << 20, 20 << 20, 0, 0.65, 1.25},
		{100, 1 << 20, 20 << 20, 0.02, 0.6, 1.25},
		{100, 1 << 20, 20 << 20, 0.1, 0.5, 1.45},
		{100, 1 << 20, 20 << 20, 0.3, 0.35, 2.1},
		{10, 100_000, 30 << 20, 0.01, 0.8, 1.1}, // takes about 30 seconds
	} {
		t.Run(fmt.Sprintf("%v Mbit a second, %v%% lost", one.rate, one.loss*100), func(t *testing.T) {
			test(t, func(t *testing.T) {
				up := way{delay: 40 * time.Millisecond, jitter: 5 * time.Millisecond, loss: one.loss}
				slow := up
				slow.rate, slow.queue = one.rate*mbit, one.queue
				n := newNetwork(t, up, slow)
				data := random(one.size)
				serve(t, n, ServerConfig{Handler: send(data)})
				c := connect(t, n, ClientConfig{Look: encoding.LookObfs})
				open(t, c, "example.com:80")
				began := time.Now()
				ask(t, c, "example.com:80", []byte("GET"), data)
				speed := float64(len(data)) / mbit / time.Since(began).Seconds() / one.rate
				down := n.down.count()
				each := float64(down.bytes) / float64(len(data))
				t.Logf("%.3f of the rate, %.3f bytes for each, %d lost and %d dropped of %d", speed, each, down.lost, down.dropped, down.sent)
				if speed < one.share || each > one.bytes {
					t.Error("too slow, or too much")
				}
			})
		})
	}
}

// TestLostHandshakes connects over a path that loses many packets.
func TestLostHandshakes(t *testing.T) {
	for _, look := range []encoding.Look{encoding.LookObfs, encoding.LookQUIC} {
		t.Run(fmt.Sprint(look), func(t *testing.T) {
			test(t, func(t *testing.T) {
				lossy := way{delay: 40 * time.Millisecond, jitter: 5 * time.Millisecond, loss: 0.1}
				n := newNetwork(t, lossy, lossy)
				serve(t, n, ServerConfig{Handler: echo})
				const count = 100
				failed := 0
				began := time.Now()
				for range count {
					c := connect(t, n, ClientConfig{Look: look})
					if _, err := c.Open(context.Background(), "example.com:80"); err != nil {
						failed++
					}
					c.Close()
				}
				average := time.Since(began) / count
				t.Logf("%v on average, %d of %d failed", average, failed, count)
				if average > 500*time.Millisecond || failed > 2 {
					t.Error("it takes too long, or fails too often")
				}
			})
		})
	}
}

// TestFlow sends datagrams in both directions, with all variants that depend on the capabilities of the peer.
func TestFlow(t *testing.T) {
	const (
		unguarded = encoding.CapGuard
		indirect  = encoding.CapGuard | encoding.CapDirect
	)
	for _, one := range []struct {
		name    string
		look    encoding.Look
		loss    float64
		without encoding.Caps
		longest int
	}{
		{"guarded", encoding.LookObfs, 0, 0, 5000},
		{"guarded, lossy", encoding.LookObfs, 0.1, 0, 5000},
		{"guarded, lossy, QUIC", encoding.LookQUIC, 0.1, 0, 5000},
		{"unguarded", encoding.LookObfs, 0, unguarded, 5000},
		{"unguarded, lossy", encoding.LookObfs, 0.1, unguarded, 1100}, // larger ones are fragmented, and lost fragments are not repaired
		{"indirect, lossy", encoding.LookObfs, 0.1, indirect, 1100},
	} {
		t.Run(one.name, func(t *testing.T) {
			test(t, func(t *testing.T) {
				lossy := way{delay: 20 * time.Millisecond, jitter: 5 * time.Millisecond, loss: one.loss}
				n := newNetwork(t, lossy, lossy)
				serve(t, n, ServerConfig{Handler: func(s *Stream, u *User, from net.Addr) {
					if !s.IsFlow() || s.Target() != "example.com:53" {
						t.Error("not the expected flow: ", s.Target())
					}
					echo(s, u, from)
				}})
				c := connect(t, n, ClientConfig{Key: testKey().Without(one.without), Look: one.look})
				s, err := c.OpenFlow(context.Background(), "example.com:53")
				common.Must(err)
				const count = 1000
				datagram := func(i int) []byte {
					return bytes.Repeat([]byte{0, byte(i), byte(i >> 8)}, 30+i*(one.longest/3-30)/count)
				}
				came := make(map[int]bool)
				done := make(chan struct{})
				go func() {
					defer close(done)
					for {
						mb, err := s.ReadMultiBuffer()
						if err != nil {
							return
						}
						for _, b := range mb {
							i := int(b.Byte(1)) | int(b.Byte(2))<<8
							if !bytes.Equal(b.Bytes(), datagram(i)) || came[i] {
								t.Errorf("datagram %d is corrupted or a duplicate", i)
							}
							came[i] = true
						}
						buf.ReleaseMulti(mb)
					}
				}()
				// This looks like a QUIC packet, which has to be dropped instead of being fragmented.
				write(t, s, bytes.Repeat([]byte{0x40}, 1500))
				for i := range count {
					write(t, s, datagram(i))
					time.Sleep(2 * time.Millisecond)
				}
				time.Sleep(time.Second)
				s.CloseWrite()
				<-done
				t.Logf("%d of %d came back", len(came), count)
				if len(came) < count*995/1000 {
					t.Error("too many datagrams were lost")
				}
			})
		})
	}
}

// TestReconnect cuts the connection of a client during a transfer. The client has to reconnect without any
// effect on the streams.
func TestReconnect(t *testing.T) {
	for _, look := range []encoding.Look{encoding.LookObfs, encoding.LookQUIC} {
		t.Run(fmt.Sprint(look), func(t *testing.T) {
			test(t, func(t *testing.T) {
				n := newNetwork(t, short, way{delay: 10 * time.Millisecond, rate: 50 * mbit, queue: 200_000})
				data := random(10 << 20)
				var source atomic.Value
				serve(t, n, ServerConfig{Handler: func(s *Stream, u *User, from net.Addr) {
					source.Store(from.String())
					send(data)(s, u, from)
				}})
				c := connect(t, n, ClientConfig{Look: look})
				time.AfterFunc(time.Second, n.cut)
				began := time.Now()
				ask(t, c, "example.com:80", []byte("GET"), data)
				t.Logf("done after %v by %d connections", time.Since(began), n.used())
				if n.used() < 2 || time.Since(began) > 10*time.Second {
					t.Error("the client did not reconnect in time")
				}
				before := source.Load()
				ask(t, c, "example.com:80", []byte("GET"), data)
				if source.Load() == before {
					t.Error("the handler got the old address of the client")
				}
			})
		})
	}
}

// TestMove changes the address of a client during a transfer, like a NAT rebinding.
func TestMove(t *testing.T) {
	for _, look := range []encoding.Look{encoding.LookObfs, encoding.LookQUIC} {
		t.Run(fmt.Sprint(look), func(t *testing.T) {
			test(t, func(t *testing.T) {
				n := newNetwork(t, short, way{delay: 10 * time.Millisecond, rate: 50 * mbit, queue: 200_000})
				data := random(10 << 20)
				s, _ := serve(t, n, ServerConfig{Handler: send(data)})
				c := connect(t, n, ClientConfig{Look: look})
				time.AfterFunc(time.Second, n.move)
				began := time.Now()
				ask(t, c, "example.com:80", []byte("GET"), data)
				t.Logf("done after %v", time.Since(began))
				s.mu.RLock()
				defer s.mu.RUnlock()
				if len(s.sessions) != 1 || time.Since(began) > 4*time.Second {
					t.Error("the session did not continue with the new address in time")
				}
			})
		})
	}
}

// TestRestart replaces the server by one that knows nothing of the client. Existing streams have to fail, and
// new ones have to work.
func TestRestart(t *testing.T) {
	test(t, func(t *testing.T) {
		n := newNetwork(t, short, short)
		before, _ := serve(t, n, ServerConfig{Handler: echo})
		c := connect(t, n, ClientConfig{Look: encoding.LookObfs})
		s := open(t, c, "example.com:80")
		write(t, s, []byte("before"))
		common.Must2(s.ReadMultiBuffer())

		before.conn.Close() // so that it cannot say goodbye
		serve(t, n, ServerConfig{Handler: echo})
		write(t, s, []byte("after"))
		began := time.Now()
		if _, err := readAll(s); err == nil {
			t.Error("a stream unknown to the server ended without an error")
		}
		if took := time.Since(began); took > 10*time.Second {
			t.Error("it took ", took, " to detect the restart")
		}
		ask(t, c, "example.com:80", []byte("anew"), []byte("anew"))
	})
}

func TestStrangePassword(t *testing.T) {
	for _, look := range []encoding.Look{encoding.LookNone, encoding.LookObfs, encoding.LookQUIC} {
		t.Run(fmt.Sprint(look), func(t *testing.T) {
			test(t, func(t *testing.T) {
				n := newNetwork(t, short, short)
				s := NewServer(n.listen(), ServerConfig{Handler: echo})
				s.AddUser(&User{Key: otherKey()})
				go s.Run()
				defer s.Close()
				c := connect(t, n, ClientConfig{Look: look})
				if _, err := c.Open(context.Background(), "example.com:80"); err != errNoAnswer {
					t.Error("unexpected error: ", err)
				}
				if n.down.count().sent > 0 {
					t.Error("the server answered a client that is not a user")
				}
			})
		})
	}
}

func TestRemoveUser(t *testing.T) {
	test(t, func(t *testing.T) {
		n := newNetwork(t, short, short)
		server, user := serve(t, n, ServerConfig{Handler: echo})
		c := connect(t, n, ClientConfig{Look: encoding.LookObfs})
		other := connect(t, n, ClientConfig{Key: otherKey(), Look: encoding.LookObfs})
		s := open(t, c, "example.com:80")
		write(t, s, []byte("before"))
		common.Must2(s.ReadMultiBuffer())
		ask(t, other, "example.com:80", []byte("other"), []byte("other"))

		server.RemoveUser(user)
		began := time.Now()
		if _, err := readAll(s); err == nil || time.Since(began) > time.Second {
			t.Error("the streams of a removed user were not closed immediately: ", err)
		}
		if _, err := c.Open(context.Background(), "example.com:80"); err == nil {
			t.Error("a removed user could connect")
		}
		ask(t, other, "example.com:80", []byte("other"), []byte("other"))
		server.AddUser(user)
		ask(t, c, "example.com:80", []byte("again"), []byte("again"))
	})
}

// TestRest checks that an idle connection is closed after a while, and that a new one is made when needed.
func TestRest(t *testing.T) {
	test(t, func(t *testing.T) {
		n := newNetwork(t, short, short)
		server, _ := serve(t, n, ServerConfig{Handler: echo})
		c := connect(t, n, ClientConfig{Look: encoding.LookObfs})
		ask(t, c, "example.com:80", []byte("one"), []byte("one"))
		sent := n.up.count().sent
		time.Sleep(clientIdle - 10*time.Second)
		if more := n.up.count().sent - sent; more > 5 {
			t.Error(more, " datagrams were sent on an idle connection")
		}
		if server.count() != 1 {
			t.Error("the session was closed too early")
		}
		time.Sleep(30 * time.Second)
		if server.count() != 0 {
			t.Error("the server did not drop the session")
		}
		ask(t, c, "example.com:80", []byte("two"), []byte("two"))
	})
}

func (s *Server) count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

// TestPatience keeps a stream open for a long time without any traffic.
func TestPatience(t *testing.T) {
	for _, look := range []encoding.Look{encoding.LookObfs, encoding.LookQUIC} {
		t.Run(fmt.Sprint(look), func(t *testing.T) {
			test(t, func(t *testing.T) {
				n := newNetwork(t, short, short)
				serve(t, n, ServerConfig{Handler: echo})
				c := connect(t, n, ClientConfig{Look: look})
				s := open(t, c, "example.com:80")
				write(t, s, []byte("one"))
				common.Must2(s.ReadMultiBuffer())
				sent := n.up.count().sent
				time.Sleep(time.Hour)
				if more := n.up.count().sent - sent; n.used() != 1 || more > 1000 {
					t.Errorf("the client sent %d datagrams on %d connections", more, n.used())
				}
				write(t, s, []byte("two"))
				s.CloseWrite()
				if got, err := readAll(s); err != nil || string(got) != "two" {
					t.Error(string(got), err)
				}
			})
		})
	}
}

// TestLength transfers data over paths with a limited MTU, which in some cases changes during the transfer.
func TestLength(t *testing.T) {
	for _, one := range []struct {
		look  encoding.Look
		mtu   int
		after time.Duration
	}{
		{encoding.LookObfs, 0, 0},
		{encoding.LookObfs, 1300, 0},
		{encoding.LookObfs, 1300, time.Second},
		{encoding.LookNone, MinMTU, 500 * time.Millisecond},
		{encoding.LookQUIC, 0, 0},
		{encoding.LookQUIC, 1300, 1500 * time.Millisecond},
	} {
		t.Run(fmt.Sprintf("%v, %d after %v", one.look, one.mtu, one.after), func(t *testing.T) {
			test(t, func(t *testing.T) {
				n := newNetwork(t, short, way{delay: 10 * time.Millisecond, rate: 50 * mbit, queue: 200_000})
				time.AfterFunc(one.after, func() { n.down.change(func(w *way) { w.mtu = one.mtu }) })
				data := random(15 << 20)
				server, _ := serve(t, n, ServerConfig{Handler: send(data)})
				c := connect(t, n, ClientConfig{Look: one.look})
				began := time.Now()
				ask(t, c, "example.com:80", []byte("GET"), data)
				took := time.Since(began)
				server.mu.RLock()
				defer server.mu.RUnlock()
				for _, s := range server.sessions {
					s.mu.Lock()
					wire := s.active.mtu
					s.mu.Unlock()
					t.Logf("datagrams of %d bytes, done after %v", wire, took)
					if longest := one.mtu; longest == 0 && wire < DefaultMTU || longest > 0 && (wire > longest || wire < longest-50) {
						t.Error("wrong path MTU")
					}
				}
				if took > 6*time.Second {
					t.Error("the transfer took too long")
				}
			})
		})
	}
}

// TestShape checks that the server answers probe requests, and respects the declared datagram sizes.
func TestShape(t *testing.T) {
	test(t, func(t *testing.T) {
		n := newNetwork(t, short, short)
		data := random(3 << 20)
		server, _ := serve(t, n, ServerConfig{Handler: send(data)})
		c := connect(t, n, ClientConfig{Look: encoding.LookNone})
		s := open(t, c, "example.com:80")
		session := s.mux.current()

		var mu sync.Mutex
		lengths := make(map[int]int)
		n.mu.Lock()
		for _, conn := range n.clients {
			seen := func(size int) {
				mu.Lock()
				defer mu.Unlock()
				lengths[size]++
			}
			conn.seen.Store(&seen)
		}
		n.mu.Unlock()
		say := func(frame, fields []byte) {
			session.mu.Lock()
			d := session.newDatagram()
			start := len(d.b)
			d.b = append(d.b, frame...)
			session.finish(d, session.active, start, fields, 0, time.Now())
			d.send()
			session.mu.Unlock()
			time.Sleep(time.Second)
		}
		say([]byte{encoding.FrameProbeReq, 0, 0, 0, 1, 2, 1000 >> 8, 1000 & 0xff, 3, 1300 >> 8, 1300 & 0xff, 200}, nil)
		mu.Lock()
		if lengths[1000] != 3 || lengths[1300] != 16 {
			t.Error("unexpected probes: ", lengths)
		}
		mu.Unlock()

		say([]byte{encoding.FrameNone}, encoding.AppendDeclaration(nil, encoding.FieldCarry, 1, []byte{1}))
		server.mu.RLock()
		for _, session := range server.sessions {
			session.mu.Lock()
			if len(session.declarations) != 2 || !session.declarations[1].seen {
				t.Error("the client did not learn the server's ports")
			}
			session.mu.Unlock()
		}
		server.mu.RUnlock()

		for version, sizes := range [][3]int{{60, 900, 1300}, {700, 1500, 0}} {
			declaration := encoding.AppendDeclaration(nil, encoding.FieldSizes, uint16(version+1),
				[]byte{byte(sizes[0] >> 8), byte(sizes[0]), byte(sizes[1] >> 8), byte(sizes[1]), byte(sizes[2] >> 8), byte(sizes[2])})
			say([]byte{encoding.FrameNone}, declaration)
			mu.Lock()
			clear(lengths)
			mu.Unlock()
			ask(t, c, "example.com:80", []byte("GET"), data)
			mu.Lock()
			count := 0
			for size, times := range lengths {
				count += times
				if size >= sizes[0] && size <= sizes[1] || sizes[2] > 0 && size > sizes[2] {
					t.Errorf("%d datagrams of %d bytes violate the declaration %v", times, size, sizes)
				}
			}
			mu.Unlock()
			if count == 0 {
				t.Error("no datagrams were recorded")
			}
		}
	})
}

func TestLimiter(t *testing.T) {
	test(t, func(t *testing.T) {
		n := newNetwork(t, short, short)
		data := random(5_000_000)
		serve(t, n, ServerConfig{Handler: send(data), Limiter: NewLimiter(1_000_000)})
		c := connect(t, n, ClientConfig{Look: encoding.LookObfs})
		began := time.Now()
		ask(t, c, "example.com:80", []byte("GET"), data)
		if took := time.Since(began); took < 5*time.Second || took > 6*time.Second {
			t.Error("expected about 5 s, not ", took)
		}
	})
}

func TestReset(t *testing.T) {
	test(t, func(t *testing.T) {
		n := newNetwork(t, short, short)
		stopped := make(chan error, 1)
		serve(t, n, ServerConfig{Handler: func(s *Stream, _ *User, _ net.Addr) {
			switch s.Target() {
			case "unreachable:1":
				s.Abort()
			case "broken:1":
				s.WriteMultiBuffer(buf.MergeBytes(nil, []byte("some")))
				time.Sleep(time.Second)
				s.Abort()
			case "endless:1":
				for {
					if err := s.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 10_000))); err != nil {
						stopped <- err
						return
					}
				}
			}
		}})
		c := connect(t, n, ClientConfig{Look: encoding.LookObfs})

		s := open(t, c, "unreachable:1")
		write(t, s, []byte("GET"))
		if _, err := readAll(s); err == nil || errors.Is(err, ErrReset) {
			t.Error("expected an error for an unreachable target, not ", err)
		}
		s = open(t, c, "broken:1")
		write(t, s, []byte("GET"))
		if got, err := readAll(s); !errors.Is(err, ErrReset) || string(got) != "some" {
			t.Error("expected some data and ErrReset: ", string(got), err)
		}
		s = open(t, c, "endless:1")
		write(t, s, []byte("GET"))
		common.Must2(s.ReadMultiBuffer())
		s.CloseRead()
		if err := <-stopped; err == nil {
			t.Error("the server was not told that nobody reads")
		}
		time.Sleep(time.Second)
		s.mux.mu.Lock()
		defer s.mux.mu.Unlock()
		if left := len(s.mux.streams); left > 1 { // the client has not closed the sending direction of the last one
			t.Error(left, " streams are left")
		}
	})
}

// TestManyStreams checks that small requests are not delayed by bulk transfers, or by a stream that nobody
// reads.
func TestManyStreams(t *testing.T) {
	test(t, func(t *testing.T) {
		up := way{delay: 25 * time.Millisecond, loss: 0.02}
		down := way{delay: 25 * time.Millisecond, loss: 0.02, rate: 50 * mbit, queue: 300_000}
		n := newNetwork(t, up, down)
		much := random(30 << 20)
		serve(t, n, ServerConfig{Handler: func(s *Stream, u *User, from net.Addr) {
			if s.Target() == "much:1" {
				send(much)(s, u, from)
			} else {
				echo(s, u, from)
			}
		}})
		c := connect(t, n, ClientConfig{Look: encoding.LookObfs})

		unread := open(t, c, "much:1")
		unread.CloseWrite()
		var all sync.WaitGroup
		all.Go(func() { ask(t, c, "much:1", nil, much) })
		time.Sleep(2 * time.Second)
		var mu sync.Mutex
		var longest, sum time.Duration
		const count = 300
		for i := range count {
			all.Go(func() {
				message := random(100 + 10*i)
				began := time.Now()
				ask(t, c, "example.com:80", message, message)
				mu.Lock()
				defer mu.Unlock()
				sum += time.Since(began)
				longest = max(longest, time.Since(began))
			})
			time.Sleep(3 * time.Millisecond)
		}
		all.Wait()
		t.Logf("%v on average, %v at most", sum/count, longest)
		if sum/count > 200*time.Millisecond || longest > time.Second {
			t.Error("small requests were delayed")
		}
		if got, err := readAll(unread); err != nil || !bytes.Equal(got, much) {
			t.Errorf("received %d bytes of the stream that was not read before: %v", len(got), err)
		}
	})
}

// TestStranger checks the relaying of QUIC connections that do not come from a user.
func TestStranger(t *testing.T) {
	test(t, func(t *testing.T) {
		n := newNetwork(t, short, short)
		site := make(chan string, 10)
		here, there := net.Pipe()
		serve(t, n, ServerConfig{Handler: echo, DialSite: func(_ context.Context, name string) (net.Conn, error) {
			site <- name
			return here, nil
		}})
		conn, _ := n.dial(context.Background())
		defer conn.Close()

		// Nothing is relayed while no user has chosen a site.
		stranger, err := encoding.NewLookInitiator(encoding.NewKey("a stranger's"), "www.example.com", time.Now())
		common.Must(err)
		hello := stranger.Flight()
		for _, b := range hello {
			conn.Write(b)
		}
		time.Sleep(time.Second)
		if len(site) > 0 {
			t.Error("relayed to ", <-site)
		}

		c := connect(t, n, ClientConfig{Look: encoding.LookQUIC})
		ask(t, c, "example.com:80", []byte("one"), []byte("one"))
		other, _ := n.dial(context.Background())
		defer other.Close()
		for _, b := range hello {
			other.Write(b)
		}
		if name := <-site; name != "www.example.com:443" {
			t.Error("relayed to ", name)
		}
		b := make([]byte, 2000)
		for range hello {
			n, err := there.Read(b)
			if err != nil || !slices.ContainsFunc(hello, func(sent []byte) bool { return bytes.Equal(b[:n], sent) }) {
				t.Error("the site did not receive what the visitor sent")
			}
		}
		answer := random(1200)
		there.Write(answer)
		if n, err := other.Read(b); err != nil || !bytes.Equal(b[:n], answer) {
			t.Error("the visitor did not receive what the site sent")
		}
		// After the handshake packets have short headers.
		later := append([]byte{0x40}, answer...)
		other.Write(later)
		if n, err := there.Read(b); err != nil || !bytes.Equal(b[:n], later) {
			t.Error("the site did not receive what the visitor sent after the handshake")
		}
		// The address of the visitor is not validated yet, so the traffic to it is limited.
		sent := n.down.count().bytes
		for range 20 {
			there.Write(answer)
		}
		if more := n.down.count().bytes - sent; more > 3*3*1250 {
			t.Error(more, " bytes were sent to an address that is not validated")
		}
		// A Handshake packet does not lift the limit if the site has not respected it.
		other.Write([]byte{0xe0, 0, 0, 0, 1, 0, 0, 0x40, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
		there.Read(b)
		sent = n.down.count().sent
		for range 20 {
			there.Write(answer)
		}
		if n.down.count().sent-sent > 1 {
			t.Error("the address was considered validated although the site exceeded the limit")
		}
		time.Sleep(3 * time.Minute)
		if _, err := there.Read(b); err == nil {
			t.Error("the socket to the site is still open")
		}
	})
}

// TestClose closes a client with an open stream. The handler has to notice it.
func TestClose(t *testing.T) {
	test(t, func(t *testing.T) {
		n := newNetwork(t, short, short)
		ended := make(chan error, 1)
		serve(t, n, ServerConfig{Handler: func(s *Stream, _ *User, _ net.Addr) {
			_, err := readAll(s)
			ended <- err
		}})
		c := connect(t, n, ClientConfig{Look: encoding.LookObfs})
		s := open(t, c, "example.com:80")
		write(t, s, []byte("GET"))
		time.Sleep(time.Second)
		c.Close()
		synctest.Wait()
		if _, err := c.Open(context.Background(), "example.com:80"); err == nil {
			t.Error("a closed client could open a stream")
		}
		if err := <-ended; err == nil {
			t.Error("the stream ended without an error")
		}
	})
}
