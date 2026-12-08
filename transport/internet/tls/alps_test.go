package tls

import (
	"context"
	gotls "crypto/tls"
	"net"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestWebsocketHandshakeTrimsALPS(t *testing.T) {
	// chrome uses the new ALPS codepoint, hellochrome_131 (in the "random" pool) and qq use the old one
	for _, name := range []string{"chrome", "hellochrome_131", "qq"} {
		client, server := net.Pipe()
		go func() {
			b := make([]byte, 4096)
			server.Read(b)
			server.Close()
		}()
		uconn := UClient(client, &gotls.Config{ServerName: "example.com", NextProtos: []string{"http/1.1"}}, GetFingerprint(name)).(*UConn)
		uconn.WebsocketHandshakeContext(context.Background())
		client.Close()
		for _, extension := range uconn.Extensions {
			switch extension.(type) {
			case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
				t.Errorf("%s: ALPS extension %T is sent with ALPN [http/1.1]", name, extension)
			}
		}
	}
}
