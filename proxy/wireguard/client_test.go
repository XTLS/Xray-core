package wireguard

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

type udpReplyConn struct {
	net.PacketConn
	src *net.UDPAddr
}

func (c *udpReplyConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return copy(p, "reply"), c.src, nil
}

func TestUDPConnClientResponseSource(t *testing.T) {
	domain := net.ParseAddress("cloudflare-quic.com")
	original := net.ParseAddress("104.18.27.14")
	peer := net.ParseAddress("104.18.26.14")
	other := net.ParseAddress("192.0.2.1")
	peer6 := net.ParseAddress("2001:db8::1")
	for _, test := range []struct {
		name                    string
		target, peer, src, want net.Address
		port                    net.Port
	}{
		{"sniffed domain", domain, peer, peer, original, 443},
		{"different port", domain, peer, peer, original, 8443},
		{"different peer", domain, peer, other, other, 443},
		{"direct IP", peer, peer, peer, peer, 443},
		{"IPv6 peer", domain, peer6, peer6, original, 443},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &UDPConnClient{
				PacketConn: &udpReplyConn{src: &net.UDPAddr{IP: test.src.IP(), Port: int(test.port)}},
				Dest:       &net.UDPAddr{IP: test.peer.IP(), Port: 443},
				DialAddr:   test.target,
			}
			mb, err := client.ReadMultiBuffer()
			if err != nil {
				t.Fatal(err)
			}
			var output buf.MultiBufferContainer
			defer output.Close()
			var writer buf.Writer = &output
			if test.target.Family().IsDomain() {
				writer = &buf.EndpointOverrideWriter{Writer: writer, Dest: test.target, OriginalDest: original}
			}
			if err := writer.WriteMultiBuffer(mb); err != nil {
				t.Fatal(err)
			}
			if got, want := output.MultiBuffer[0].UDP, net.UDPDestination(test.want, test.port); got == nil || *got != want {
				t.Fatalf("response source = %v, want %v", got, want)
			}
		})
	}
}
