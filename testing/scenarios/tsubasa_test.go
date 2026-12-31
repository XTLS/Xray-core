package scenarios

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/testing/servers/udp"
	"golang.org/x/sync/errgroup"
)

// TestTsubasa passes TCP and UDP traffic through a server and clients with all looks.
func TestTsubasa(t *testing.T) {
	tcpServer := tcp.Server{MsgProcessor: xor}
	tcpDest, err := tcpServer.Start()
	common.Must(err)
	defer tcpServer.Close()
	udpServer := udp.Server{MsgProcessor: xor}
	udpDest, err := udpServer.Start()
	common.Must(err)
	defer udpServer.Close()

	server := func(freedom string) net.Port {
		port := udp.PickPort()
		startJSON(t, fmt.Sprintf(`{
			"log": {"loglevel": "warning"},
			"inbounds": [{
				"listen": "127.0.0.1", "port": %d, "protocol": "tsubasa",
				"settings": {"users": [{"password": "one", "email": "one@xray.com"}, {"password": "two", "email": "two@xray.com", "level": 1}]}
			}],
			"outbounds": [{"protocol": "freedom", "settings": %s}]
		}`, port, freedom))
		return port
	}
	client := func(t *testing.T, serverPort net.Port, password, look string) (clientTCP, clientUDP net.Port) {
		clientTCP, clientUDP = tcp.PickPort(), udp.PickPort()
		inbound := func(port net.Port, dest net.Destination) string {
			return fmt.Sprintf(`{"listen": "127.0.0.1", "port": %d, "protocol": "tunnel", "settings": {"address": "127.0.0.1", "port": %d, "network": %q}}`,
				port, dest.Port, dest.Network.SystemString())
		}
		startJSON(t, fmt.Sprintf(`{
			"log": {"loglevel": "warning"},
			"inbounds": [%s, %s],
			"outbounds": [{
				"protocol": "tsubasa",
				"settings": {"address": "127.0.0.1", "port": %d, "password": %q, "look": %q, "serverName": "www.example.com"}
			}]
		}`, inbound(clientTCP, tcpDest), inbound(clientUDP, udpDest), serverPort, password, look))
		return clientTCP, clientUDP
	}

	serverPort := server(`{"firewall": [{"action": "allow"}]}`)
	for look, password := range map[string]string{"none": "one", "obfs": "two", "obfs-tls": "one", "quic": "two"} {
		t.Run(look, func(t *testing.T) {
			clientTCP, clientUDP := client(t, serverPort, password, look)
			var errg errgroup.Group
			for range 5 {
				errg.Go(testTCPConn(clientTCP, 1024*1024, time.Second*20))
			}
			for _, size := range []int{1, 1024, 4096} { // the last one is fragmented
				errg.Go(testUDPConn(clientUDP, size, time.Second*5))
			}
			if err := errg.Wait(); err != nil {
				t.Error(err)
			}
		})
	}

	// By default users have no access to the server's own network.
	private, _ := client(t, server(`{}`), "one", "obfs")
	if testTCPConn(private, 1024, time.Second)() == nil {
		t.Error("a user can access the server's own network")
	}
	refused, _ := client(t, serverPort, "three", "obfs")
	if testTCPConn(refused, 1024, time.Second)() == nil {
		t.Error("a client with a wrong password can connect")
	}
}

// TestTsubasaSite connects to a server with HTTP/3 without being a user, and expects to get the configured
// site.
func TestTsubasaSite(t *testing.T) {
	certificate, hash := cert.MustGenerate(nil, cert.DNSNames("www.example.com"), cert.CommonName("www.example.com"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	common.Must(err)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.LocalHostIP.IP()})
	common.Must(err)
	defer conn.Close()
	content := make([]byte, 300_000)
	common.Must2(rand.Read(content))
	site := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{pair}}),
		Handler:   http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(content) }),
	}
	go site.Serve(conn)
	defer site.Close()

	serverPort := udp.PickPort()
	startJSON(t, fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"inbounds": [{
			"listen": "127.0.0.1", "port": %d, "protocol": "tsubasa",
			"settings": {"users": [{"password": "one"}], "site": %q}
		}],
		"outbounds": [{"protocol": "freedom"}]
	}`, serverPort, conn.LocalAddr()))

	client := &http3.Transport{TLSClientConfig: &tls.Config{
		ServerName:         "www.example.com",
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(certs [][]byte, _ [][]*x509.Certificate) error {
			if sha256.Sum256(certs[0]) != hash {
				t.Error("got another certificate than that of the site")
			}
			return nil
		},
	}}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", serverPort), nil)
	common.Must(err)
	response, err := client.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if got, err := io.ReadAll(response.Body); err != nil || !bytes.Equal(got, content) {
		t.Errorf("received %d of %d bytes: %v", len(got), len(content), err)
	}
}
