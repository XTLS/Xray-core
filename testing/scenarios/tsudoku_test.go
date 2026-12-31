package scenarios

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/testing/servers/udp"
)

// The tsudoku finalmask over every protocol: each case runs a server and a
// client in process, built from JSON, and passes TCP (and, where the protocol
// carries it, UDP) traffic through both.

const tsudokuPassword = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"

type maskCase struct {
	name string
	udp  bool // the mask wraps datagrams, not a stream
	// server and client return the inbound and the outbound, given the
	// server port and the finalmask JSON.
	server, client func(port net.Port, mask string) string
	udpTraffic     bool
}

func x25519Pair() (priv, pub []byte) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	common.Must(err)
	return k.Bytes(), k.PublicKey().Bytes()
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jsonLines(pem []byte) string {
	b, err := json.Marshal(strings.Split(strings.TrimSpace(string(pem)), "\n"))
	common.Must(err)
	return string(b)
}

func maskCases(t *testing.T) []maskCase {
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	tcpStream := func(extra string) func(string) string {
		return func(mask string) string {
			return fmt.Sprintf(`{"network":"raw"%s,"finalmask":{"tcp":[%s]}}`, extra, mask)
		}
	}
	plain := tcpStream("")

	encPriv, encPub := x25519Pair()
	realityPriv, realityPub := x25519Pair()
	wgServer, wgServerPub := x25519Pair()
	wgClient, wgClientPub := x25519Pair()
	std := base64.StdEncoding.EncodeToString

	// TLS for Hysteria, and the target REALITY borrows its handshake from.
	certificate, hash := cert.MustGenerate(nil, cert.DNSNames("example.com"), cert.CommonName("example.com"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	common.Must(err)
	target, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
	common.Must(err)
	t.Cleanup(func() { target.Close() })
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				buf := make([]byte, 1024)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}()
		}
	}()

	inbound := func(protocol, settings string, stream func(string) string) func(net.Port, string) string {
		return func(port net.Port, mask string) string {
			return fmt.Sprintf(`{"listen":"127.0.0.1","port":%d,"protocol":%q,"settings":%s,"streamSettings":%s}`, port, protocol, settings, stream(mask))
		}
	}
	outbound := func(protocol, settings string, stream func(string) string) func(net.Port, string) string {
		return func(port net.Port, mask string) string {
			return fmt.Sprintf(`{"protocol":%q,"settings":%s,"streamSettings":%s}`, protocol, strings.ReplaceAll(settings, "PORT", port.String()), stream(mask))
		}
	}

	return []maskCase{
		{
			name:   "vless",
			server: inbound("vless", `{"decryption":"none","clients":[{"id":"`+id+`"},{"id":"00000000-0000-0000-0000-000000000001"}]}`, plain),
			client: outbound("vless", `{"address":"127.0.0.1","port":PORT,"id":"`+id+`","encryption":"none"}`, plain),
		},
		{
			name:   "vless-encryption",
			server: inbound("vless", `{"decryption":"mlkem768x25519plus.native.600s.`+b64(encPriv)+`","clients":[{"id":"`+id+`"},{"id":"00000000-0000-0000-0000-000000000001"}]}`, plain),
			client: outbound("vless", `{"address":"127.0.0.1","port":PORT,"id":"`+id+`","encryption":"mlkem768x25519plus.native.0rtt.`+b64(encPub)+`"}`, plain),
		},
		{
			name: "vless-reality",
			server: inbound("vless", `{"decryption":"none","clients":[{"id":"`+id+`"},{"id":"00000000-0000-0000-0000-000000000001"}]}`,
				tcpStream(`,"security":"reality","realitySettings":{"target":"`+target.Addr().String()+`","serverNames":["example.com"],"privateKey":"`+b64(realityPriv)+`","shortIds":[""]}`)),
			client: outbound("vless", `{"address":"127.0.0.1","port":PORT,"id":"`+id+`","encryption":"none"}`,
				tcpStream(`,"security":"reality","realitySettings":{"serverName":"example.com","publicKey":"`+b64(realityPub)+`","fingerprint":"chrome"}`)),
		},
		{
			name:   "vless-ws",
			server: inbound("vless", `{"decryption":"none","clients":[{"id":"`+id+`"}]}`, func(m string) string { return `{"network":"ws","finalmask":{"tcp":[` + m + `]}}` }),
			client: outbound("vless", `{"address":"127.0.0.1","port":PORT,"id":"`+id+`","encryption":"none"}`, func(m string) string { return `{"network":"ws","finalmask":{"tcp":[` + m + `]}}` }),
		},
		{
			name:   "vless-mkcp",
			udp:    true,
			server: inbound("vless", `{"decryption":"none","clients":[{"id":"`+id+`"}]}`, func(m string) string { return `{"network":"kcp","finalmask":{"udp":[` + m + `]}}` }),
			client: outbound("vless", `{"address":"127.0.0.1","port":PORT,"id":"`+id+`","encryption":"none"}`, func(m string) string { return `{"network":"kcp","finalmask":{"udp":[` + m + `]}}` }),
		},
		{
			name:   "vmess",
			server: inbound("vmess", `{"clients":[{"id":"`+id+`"}]}`, plain),
			client: outbound("vmess", `{"address":"127.0.0.1","port":PORT,"id":"`+id+`"}`, plain),
		},
		{
			name:   "trojan",
			server: inbound("trojan", `{"clients":[{"password":"trojan-pass"}]}`, plain),
			client: outbound("trojan", `{"address":"127.0.0.1","port":PORT,"password":"trojan-pass"}`, plain),
		},
		{
			name:   "shadowsocks",
			server: inbound("shadowsocks", `{"method":"aes-128-gcm","password":"ss-pass"}`, plain),
			client: outbound("shadowsocks", `{"address":"127.0.0.1","port":PORT,"method":"aes-128-gcm","password":"ss-pass"}`, plain),
		},
		{
			name:   "shadowsocks-2022",
			server: inbound("shadowsocks", `{"method":"2022-blake3-aes-128-gcm","password":"`+std(make([]byte, 16))+`","clients":[{"password":"`+std([]byte("0123456789abcdef"))+`"},{"password":"`+std([]byte("fedcba9876543210"))+`"}]}`, plain),
			client: outbound("shadowsocks", `{"address":"127.0.0.1","port":PORT,"method":"2022-blake3-aes-128-gcm","password":"`+std(make([]byte, 16))+`:`+std([]byte("0123456789abcdef"))+`"}`, plain),
		},
		{
			name:   "socks",
			server: inbound("socks", `{"auth":"password","accounts":[{"user":"u","pass":"p"}],"udp":false}`, plain),
			client: outbound("socks", `{"address":"127.0.0.1","port":PORT,"user":"u","pass":"p"}`, plain),
		},
		{
			name:   "http",
			server: inbound("http", `{"accounts":[{"user":"u","pass":"p"}]}`, plain),
			client: outbound("http", `{"address":"127.0.0.1","port":PORT,"user":"u","pass":"p"}`, plain),
		},
		{
			name:       "hysteria",
			udp:        true,
			udpTraffic: true,
			server: inbound("hysteria", `{"version":2,"clients":[{"auth":"hy-pass"}]}`, func(m string) string {
				return `{"network":"hysteria","security":"tls","tlsSettings":{"certificates":[{"certificate":` + jsonLines(certPEM) + `,"key":` + jsonLines(keyPEM) + `}]},"hysteriaSettings":{"version":2},"finalmask":{"udp":[` + m + `]}}`
			}),
			client: outbound("hysteria", `{"version":2,"address":"127.0.0.1","port":PORT}`, func(m string) string {
				return `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"example.com","pinnedPeerCertSha256":"` + hex.EncodeToString(hash[:]) + `"},"hysteriaSettings":{"version":2,"auth":"hy-pass"},"finalmask":{"udp":[` + m + `]}}`
			}),
		},
		{
			name:       "wireguard",
			udp:        true,
			udpTraffic: true,
			server: inbound("wireguard", `{"secretKey":"`+std(wgServer)+`","peers":[{"publicKey":"`+std(wgClientPub)+`","allowedIPs":["10.0.0.2/32"]}],"mtu":1280}`,
				func(m string) string { return `{"finalmask":{"udp":[` + m + `]}}` }),
			client: outbound("wireguard", `{"secretKey":"`+std(wgClient)+`","address":["10.0.0.2/32"],"peers":[{"publicKey":"`+std(wgServerPub)+`","endpoint":"127.0.0.1:PORT"}],"mtu":1280}`,
				func(m string) string { return `{"finalmask":{"udp":[` + m + `]}}` }),
		},
		{
			name:       "tsubasa",
			udp:        true,
			udpTraffic: true,
			server: inbound("tsubasa", `{"users":[{"password":"tsubasa-pass"}]}`,
				func(m string) string { return `{"finalmask":{"udp":[` + m + `]}}` }),
			client: outbound("tsubasa", `{"address":"127.0.0.1","port":PORT,"password":"tsubasa-pass"}`,
				func(m string) string { return `{"finalmask":{"udp":[` + m + `]}}` }),
		},
	}
}

func startJSON(t *testing.T, config string) {
	t.Helper()
	c, err := serial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatalf("%v\n%s", err, config)
	}
	instance, err := core.New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
}

// runMaskCase starts the server and the client of c with mask and checks
// traffic through them. Every flow is redirected by the server to the echo
// servers, so that a protocol whose server does not reach loopback addresses
// through its tunnel, WireGuard's, carries it too.
func runMaskCase(t *testing.T, c maskCase, mask string) {
	clientTCP, clientUDP := startMaskCase(t, c, mask, mask)
	if !WaitConnAvailableWithTest(t, testTCPConn(clientTCP, 8<<10, time.Second)) {
		t.Fatal("no TCP through the mask")
	}
	if c.udpTraffic && !WaitConnAvailableWithTest(t, testUDPConn(clientUDP, 1<<10, time.Second)) {
		t.Fatal("no UDP through the mask")
	}
}

// startMaskCase starts the server of c with serverMask and its client with
// clientMask, and returns the client's TCP and UDP ports.
func startMaskCase(t *testing.T, c maskCase, serverMask, clientMask string) (clientTCP, clientUDP net.Port) {
	tcpServer := tcp.Server{MsgProcessor: xor}
	tcpDest, err := tcpServer.Start()
	common.Must(err)
	t.Cleanup(func() { tcpServer.Close() })
	udpServer := udp.Server{MsgProcessor: xor}
	udpDest, err := udpServer.Start()
	common.Must(err)
	t.Cleanup(func() { udpServer.Close() })

	var serverPort net.Port
	if c.udp {
		serverPort = udp.PickPort()
	} else {
		serverPort = tcp.PickPort()
	}
	redirect := func(tag string, dest net.Destination) string {
		return fmt.Sprintf(`{"tag":%q,"protocol":"freedom","settings":{"redirect":"127.0.0.1:%d","firewall":[{"action":"allow"}]}}`, tag, dest.Port)
	}
	startJSON(t, fmt.Sprintf(`{"log":{"loglevel":"warning"},"inbounds":[%s],"outbounds":[%s,%s],
		"routing":{"rules":[{"network":"udp","outboundTag":"udp"}]}}`,
		c.server(serverPort, serverMask), redirect("tcp", tcpDest), redirect("udp", udpDest)))

	clientTCP, clientUDP = tcp.PickPort(), udp.PickPort()
	startJSON(t, fmt.Sprintf(`{"log":{"loglevel":"warning"},"inbounds":[
		{"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"10.0.0.9","port":%d,"network":"tcp"}},
		{"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"10.0.0.9","port":%d,"network":"udp"}}],
		"outbounds":[%s]}`, clientTCP, tcpDest.Port, clientUDP, udpDest.Port, c.client(serverPort, clientMask)))
	return clientTCP, clientUDP
}

func TestTsudokuFinalmaskProtocols(t *testing.T) {
	masks := [...]string{
		`{"type":"tsudoku","settings":{"password":"` + tsudokuPassword + `"}}`,
		`{"type":"tsudoku","settings":{"password":"` + tsudokuPassword + `","lowEntropy":true,"paddingRate":0.3}}`,
	}
	for i, c := range maskCases(t) {
		t.Run(c.name, func(t *testing.T) { runMaskCase(t, c, masks[i%2]) })
	}
}

// TestTsudokuFinalmaskConfig checks that a missing or non-UUID password, or an
// out-of-range paddingRate, is refused.
func TestTsudokuFinalmaskConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		mask string
		want string
	}{
		"missing password": {`{"type":"tsudoku"}`, `"password" must be a UUID`},
		"weak password":    {`{"type":"tsudoku","settings":{"password":"123456"}}`, `"password" must be a UUID`},
		"bad paddingRate":  {`{"type":"tsudoku","settings":{"password":"` + tsudokuPassword + `","paddingRate":1.5}}`, `"paddingRate" must be between 0 and 1`},
	} {
		config := `{"inbounds":[{"port":1,"protocol":"socks","settings":{"auth":"noauth"},"streamSettings":{"finalmask":{"tcp":[` + tc.mask + `]}}}]}`
		if _, err := serial.LoadJSONConfig(strings.NewReader(config)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want %q, got %v", name, tc.want, err)
		}
	}
}

// TestTsudokuFinalmaskMismatch checks, over a stream and over datagrams, that
// ends disagreeing on the password or the layout pass no traffic: the mask is
// on the path.
func TestTsudokuFinalmaskMismatch(t *testing.T) {
	const (
		base      = `{"type":"tsudoku","settings":{"password":"` + tsudokuPassword + `"}}`
		otherPass = `{"type":"tsudoku","settings":{"password":"00000000-0000-0000-0000-000000000001"}}`
		otherMode = `{"type":"tsudoku","settings":{"password":"` + tsudokuPassword + `","lowEntropy":true}}`
	)
	for _, c := range maskCases(t) {
		if c.name != "vless" && c.name != "hysteria" {
			continue
		}
		for kind, serverMask := range map[string]string{"password": otherPass, "layout": otherMode} {
			t.Run(c.name+"-"+kind, func(t *testing.T) {
				clientTCP, _ := startMaskCase(t, c, serverMask, base)
				if err := testTCPConn(clientTCP, 1024, time.Second)(); err == nil {
					t.Fatal("traffic passed between mismatched masks")
				}
			})
		}
	}
}
