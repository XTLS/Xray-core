package internet_test

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// Windows returns an error for a datagram that is larger than the buffer, a read loop must not see it.
func TestListenSystemUDPTooLargeDatagram(t *testing.T) {
	conn, err := internet.ListenSystemUDP(context.Background(), &net.UDPAddr{IP: net.LocalHostIP.IP()}, nil)
	common.Must(err)
	defer conn.Close()
	client, err := net.Dial("udp", conn.LocalAddr().String())
	common.Must(err)
	defer client.Close()
	common.Must2(client.Write(make([]byte, 600)))
	common.Must2(client.Write(make([]byte, 10)))

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		n, _, err := conn.ReadFrom(make([]byte, 512))
		if err != nil {
			t.Fatal(err)
		}
		if n == 10 {
			return
		}
	}
}
