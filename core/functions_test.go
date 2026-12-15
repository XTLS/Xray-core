package core_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/testing/servers/udp"
)

func xor(b []byte) []byte {
	r := make([]byte, len(b))
	for i, v := range b {
		r[i] = v ^ 'c'
	}
	return r
}

func xor2(b []byte) []byte {
	r := make([]byte, len(b))
	for i, v := range b {
		r[i] = v ^ 'd'
	}
	return r
}

const directDialTestConfig = `{
	"outbounds": [{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}]
}`

func startDialTestInstance(t *testing.T, config string) *core.Instance {
	t.Helper()
	server, err := core.StartInstance("json", []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func TestXrayDial(t *testing.T) {
	tcpServer := tcp.Server{
		MsgProcessor: xor,
	}
	dest, err := tcpServer.Start()
	common.Must(err)
	defer tcpServer.Close()

	server := startDialTestInstance(t, directDialTestConfig)
	defer server.Close()

	conn, err := core.Dial(context.Background(), server, dest)
	common.Must(err)
	defer conn.Close()

	const size = 10240 * 1024
	payload := make([]byte, size)
	common.Must2(rand.Read(payload))

	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}

	receive := make([]byte, size)
	if _, err := io.ReadFull(conn, receive); err != nil {
		t.Fatal("failed to read all response: ", err)
	}

	if !bytes.Equal(xor(receive), payload) {
		t.Error("decoded echo differs from the sent payload")
	}
}

func TestXrayDialUDPConn(t *testing.T) {
	udpServer := udp.Server{
		MsgProcessor: xor,
	}
	dest, err := udpServer.Start()
	common.Must(err)
	defer udpServer.Close()

	server := startDialTestInstance(t, directDialTestConfig)
	defer server.Close()

	conn, err := core.Dial(context.Background(), server, dest)
	common.Must(err)
	defer conn.Close()

	const size = 1024
	payload := make([]byte, size)
	common.Must2(rand.Read(payload))

	for i := 0; i < 2; i++ {
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
	}

	time.Sleep(time.Millisecond * 500)

	receive := make([]byte, size*2)
	for i := 0; i < 2; i++ {
		n, err := conn.Read(receive)
		if err != nil {
			t.Fatal("expect no error, but got ", err)
		}
		if n != size {
			t.Fatal("expect read size ", size, " but got ", n)
		}

		if r := cmp.Diff(xor(receive[:n]), payload); r != "" {
			t.Fatal(r)
		}
	}
}

func TestXrayDialUDP(t *testing.T) {
	udpServer1 := udp.Server{
		MsgProcessor: xor,
	}
	dest1, err := udpServer1.Start()
	common.Must(err)
	defer udpServer1.Close()

	udpServer2 := udp.Server{
		MsgProcessor: xor2,
	}
	dest2, err := udpServer2.Start()
	common.Must(err)
	defer udpServer2.Close()

	server := startDialTestInstance(t, fmt.Sprintf(`{
		"stats": {},
		"policy": {
			"levels": {"0": {"statsUserUplink": true}},
			"system": {"statsOutboundUplink": true}
		},
		"routing": {"rules": [
			{"type": "field", "port": "%d", "outboundTag": "route-a"},
			{"type": "field", "port": "%d", "outboundTag": "route-b"}
		]},
		"outbounds": [
			{"tag": "route-a", "protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}},
			{"tag": "route-b", "protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}
		]
	}`, dest1.Port, dest2.Port))
	defer server.Close()

	testCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ctx := session.ContextWithInbound(testCtx, &session.Inbound{User: &protocol.MemoryUser{Email: "udp@example.test"}})
	conn, err := core.DialUDP(ctx, server)
	common.Must(err)
	defer conn.Close()

	const size = 1024
	roundTrip := func(c net.PacketConn, dest net.Destination, decode func([]byte) []byte, uplink int64) {
		t.Helper()
		payload := make([]byte, size)
		common.Must2(rand.Read(payload))

		n, err := c.WriteTo(payload, &net.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)})
		if err != nil || n != size {
			t.Fatalf("write to %v: n=%d err=%v", dest, n, err)
		}
		counter := server.Stats.GetCounter("user>>>udp@example.test>>>traffic>>>uplink")
		if counter == nil || counter.Value() != uplink {
			t.Fatalf("UDP write not accounted before return: %v, want %d", counter, uplink)
		}

		receive := make([]byte, size)
		n, addr, err := c.ReadFrom(receive)
		if err != nil || n != size {
			t.Fatalf("read from %v: n=%d err=%v", dest, n, err)
		}
		source, ok := addr.(*net.UDPAddr)
		if !ok || !source.IP.Equal(dest.Address.IP()) || source.Port != int(dest.Port) {
			t.Fatalf("reply source = %v, want %v", addr, dest)
		}

		if diff := cmp.Diff(payload, decode(receive)); diff != "" {
			t.Fatal(diff)
		}
	}
	checkRouteBytes := func(tag string, want int64) {
		t.Helper()
		if counter := server.Stats.GetCounter("outbound>>>" + tag + ">>>traffic>>>uplink"); counter == nil || counter.Value() != want {
			t.Fatalf("outbound %s uplink = %v, want %d bytes", tag, counter, want)
		}
	}

	roundTrip(conn, dest1, xor, size)
	roundTrip(conn, dest2, xor2, 2*size)
	roundTrip(conn, dest1, xor, 3*size)
	checkRouteBytes("route-a", 3*size)
	checkRouteBytes("route-b", 0)

	// A fresh association starting at B must select B's configured route.
	secondConn, err := core.DialUDP(ctx, server)
	common.Must(err)
	defer secondConn.Close()
	roundTrip(secondConn, dest2, xor2, 4*size)
	checkRouteBytes("route-a", 3*size)
	checkRouteBytes("route-b", size)
}
