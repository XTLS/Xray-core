package buf_test

import (
	"bytes"
	"crypto/rand"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type countingBytes struct{ atomic.Int64 }

func (c *countingBytes) Value() int64      { return c.Load() }
func (c *countingBytes) Set(n int64) int64 { return c.Swap(n) }
func (c *countingBytes) Add(n int64) int64 { return c.Int64.Add(n) - n }

// Behind a PROXY protocol header everything arrives, whatever came together with the header, the client's address and the
// counters are right, and the data is read in large pieces again.
func TestProxyProtocolReader(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := &proxyproto.Listener{Listener: inner, Policy: func(net.Addr) (proxyproto.Policy, error) { return proxyproto.REQUIRE, nil }}
	defer listener.Close()

	for _, version := range []byte{1, 2} {
		for _, together := range []int{0, 1, 3000, 4096, 5000, 100_000} {
			for _, counted := range []bool{false, true} {
				data := make([]byte, 3_000_000)
				rand.Read(data)
				header, err := (&proxyproto.Header{
					Version: version, Command: proxyproto.PROXY, TransportProtocol: proxyproto.TCPv4,
					SourceAddr:      &net.TCPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 1234},
					DestinationAddr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443},
				}).Format()
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					client, err := net.Dial("tcp", inner.Addr().String())
					if err != nil {
						return
					}
					defer client.Close()
					client.Write(append(header, data[:together]...))
					time.Sleep(20 * time.Millisecond)
					client.Write(data[together:])
				}()

				conn, err := listener.Accept()
				if err != nil {
					t.Fatal(err)
				}
				counter := new(countingBytes)
				var source net.Conn = conn
				if counted {
					source = &stat.CounterConnection{Connection: conn, ReadCounter: counter}
				}
				source.SetReadDeadline(time.Now().Add(20 * time.Second))
				reader := NewReader(source)
				var got []byte
				largest := 0
				for {
					mb, err := reader.ReadMultiBuffer()
					if err != nil {
						break
					}
					largest = max(largest, int(mb.Len()))
					for _, b := range mb {
						got = append(got, b.Bytes()...)
					}
					ReleaseMulti(mb)
				}
				if !bytes.Equal(got, data) {
					t.Errorf("version %d, %d bytes with the header: %d of %d bytes, or others", version, together, len(got), len(data))
				}
				if address := source.RemoteAddr().String(); address != "198.51.100.7:1234" {
					t.Errorf("the client is %s", address)
				}
				if counted && counter.Value() != int64(len(data)) {
					t.Errorf("counted %d of %d", counter.Value(), len(data))
				}
				if largest <= Size {
					t.Errorf("version %d, %d with the header, counted %v: never more than %d bytes at a time", version, together, counted, largest)
				}
				conn.Close()
			}
		}
	}
}

// Counting the bytes of a connection does not make reading it slower either.
func TestCountedReader(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	data := make([]byte, 3_000_000)
	rand.Read(data)
	go func() {
		client, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			return
		}
		defer client.Close()
		client.Write(data)
	}()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	counter := new(countingBytes)
	reader := NewReader(&stat.CounterConnection{Connection: conn, ReadCounter: counter})
	var got []byte
	largest := 0
	for {
		mb, err := reader.ReadMultiBuffer()
		if err != nil {
			break
		}
		largest = max(largest, int(mb.Len()))
		for _, b := range mb {
			got = append(got, b.Bytes()...)
		}
		ReleaseMulti(mb)
	}
	if !bytes.Equal(got, data) || counter.Value() != int64(len(data)) || largest <= Size {
		t.Errorf("%d of %d bytes, counted %d, at most %d at a time", len(got), len(data), counter.Value(), largest)
	}
}

// A counted UDP connection is still read packet by packet, and an empty packet does not end it.
func TestCountedPackets(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	conn, err := net.Dial("udp", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	full := strings.Repeat("x", Size)
	for _, packet := range []string{full, "", "two", "three"} {
		if _, err := server.WriteTo([]byte(packet), conn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	reader := NewReader(&stat.CounterConnection{Connection: conn, ReadCounter: new(countingBytes)})
	var got []string
	for len(got) < 3 {
		mb, err := reader.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("after %d packets: %v", len(got), err)
		}
		if len(mb) > 1 {
			t.Errorf("%d buffers for one packet", len(mb))
		}
		if !mb.IsEmpty() {
			got = append(got, mb.String())
		}
		ReleaseMulti(mb)
	}
	if got[0] != full || got[1] != "two" || got[2] != "three" {
		t.Errorf("%d packets, or others", len(got))
	}
}
