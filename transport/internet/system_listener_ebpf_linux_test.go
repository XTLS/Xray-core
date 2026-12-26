package internet_test

import (
	"net"
	"strings"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
)

func TestEBPFListenerSocketError(t *testing.T) {
	opts := &internet.SocketConfig{CustomSockopt: []*internet.CustomSockopt{{}}}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	for _, mode := range []internet.SocketConfig_TProxyMode{internet.SocketConfig_Off, internet.SocketConfig_EBPF} {
		opts.Tproxy = mode
		conn, err := internet.ListenSystemUDP(t.Context(), addr, opts)
		if conn != nil {
			conn.Close()
		}
		if mode == internet.SocketConfig_EBPF {
			if err == nil || !strings.Contains(err.Error(), "No opt!") {
				t.Fatalf("expected socket option failure, got %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}
}
