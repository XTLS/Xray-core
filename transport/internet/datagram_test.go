package internet

import (
	"net"
	"testing"

	"github.com/xtls/xray-core/common"
)

func TestReadAfterTooLargeDatagram(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	common.Must(err)
	defer conn.Close()
	for _, size := range []int{20, 5} {
		common.Must2(conn.WriteTo(make([]byte, size), conn.LocalAddr()))
	}
	b := make([]byte, 10)
	if _, _, err := conn.ReadFrom(b); err != nil && !IsDatagramTooLarge(err) {
		t.Fatal(err)
	}
	if n, _, err := conn.ReadFrom(b); n != 5 || err != nil {
		t.Fatal(n, err)
	}
}
