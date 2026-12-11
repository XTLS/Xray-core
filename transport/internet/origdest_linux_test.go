//go:build linux

package internet

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	xnet "github.com/xtls/xray-core/common/net"
)

func TestGetOriginalDestination(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	conn, err := net.Dial("tcp4", listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()

	accepted, err := listener.Accept()
	require.NoError(t, err)
	defer accepted.Close()

	dest, err := OriginalDestination(accepted, &SocketConfig{Tproxy: SocketConfig_Redirect})
	if err != nil {
		require.ErrorContains(t, err, "failed to call getsockopt")
		return
	}
	require.Equal(t, xnet.DestinationFromAddr(listener.Addr()), dest)
}
