package scenarios

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

// startVlessEncryption runs a client whose tunnel to dest uses VLESS Encryption with 0-RTT.
// restart replaces the server by one that holds none of the client's tickets.
func startVlessEncryption(t *testing.T, flow string, dest net.Destination) (clientPort net.Port, restart func()) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	common.Must(err)
	userID := protocol.NewID(uuid.New())
	serverPort := pickPort(t)
	relayPort := startDelayRelay(t, serverPort)
	// A fresh value per start: starting a server adds the default apps to its config.
	serverConfig := func() *core.Config {
		return &core.Config{
			App: []*serial.TypedMessage{
				serial.ToTypedMessage(&log.Config{ErrorLogLevel: clog.Severity_Debug, ErrorLogType: log.LogType_Console}),
			},
			Inbound: []*core.InboundHandlerConfig{{
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(serverPort)}},
					Listen:   net.NewIPOrDomain(net.LocalHostIP),
				}),
				ProxySettings: serial.ToTypedMessage(&inbound.Config{
					Users:       []*protocol.User{{Account: serial.ToTypedMessage(&vless.Account{Id: userID.String(), Flow: flow})}},
					Decryption:  base64.RawURLEncoding.EncodeToString(key.Bytes()),
					SecondsFrom: 600,
				}),
			}},
			Outbound: []*core.OutboundHandlerConfig{{
				ProxySettings: serial.ToTypedMessage(&freedom.Config{
					Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
				}),
			}},
		}
	}
	clientPort = pickPort(t)
	clientConfig := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&log.Config{ErrorLogLevel: clog.Severity_Debug, ErrorLogType: log.LogType_Console}),
		},
		Inbound: []*core.InboundHandlerConfig{{
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(clientPort)}},
				Listen:   net.NewIPOrDomain(net.LocalHostIP),
			}),
			ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
				RewriteAddress:  net.NewIPOrDomain(dest.Address),
				RewritePort:     uint32(dest.Port),
				AllowedNetworks: []net.Network{net.Network_TCP},
			}),
		}},
		Outbound: []*core.OutboundHandlerConfig{{
			ProxySettings: serial.ToTypedMessage(&outbound.Config{
				Vnext: &protocol.ServerEndpoint{
					Address: net.NewIPOrDomain(net.LocalHostIP),
					Port:    uint32(relayPort),
					User: &protocol.User{Account: serial.ToTypedMessage(&vless.Account{
						Id:         userID.String(),
						Flow:       flow,
						Encryption: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
						Seconds:    1,
					})},
				},
			}),
		}},
	}

	server, err := InitializeServerConfig(serverConfig())
	common.Must(err)
	t.Cleanup(func() { CloseServer(server) })
	client, err := InitializeServerConfig(clientConfig)
	common.Must(err)
	t.Cleanup(func() { CloseServer(client) })

	return clientPort, func() {
		CloseServer(server)
		server, err = InitializeServerConfig(serverConfig())
		common.Must(err)
	}
}

// startDelayRelay forwards to a local port and holds back what comes from it for 50 ms,
// so that a client sends on before it hears that its ticket is refused.
func startDelayRelay(t *testing.T, port net.Port) net.Port {
	return listenLocal(t, func(conn net.Conn) {
		server, err := net.Dial("tcp", net.TCPDestination(net.LocalHostIP, port).NetAddr())
		if err != nil {
			return
		}
		defer server.Close()
		go func() {
			io.Copy(server, conn)
			server.Close()
		}()
		b := make([]byte, 64*1024)
		for {
			n, err := server.Read(b)
			time.Sleep(50 * time.Millisecond)
			if _, werr := conn.Write(b[:n]); err != nil || werr != nil {
				return
			}
		}
	}).Port
}

func listenLocal(t *testing.T, handle func(net.Conn)) net.Destination {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(conn)
			}()
		}
	}()
	return net.DestinationFromAddr(listener.Addr())
}

func forEachFlow(t *testing.T, test func(t *testing.T, flow string)) {
	t.Run("plain", func(t *testing.T) { test(t, "") })
	t.Run("vision", func(t *testing.T) { test(t, vless.XRV) })
}

// testTicket makes a request with a full handshake, one on the ticket it left, one on a
// ticket the server no longer holds, and one after that.
func testTicket(t *testing.T, flow string, dest net.Destination, request func(net.Port) error) {
	clientPort, restart := startVlessEncryption(t, flow, dest)
	for _, name := range []string{"full handshake", "valid ticket", "stale ticket", "after the stale ticket"} {
		if name == "stale ticket" {
			restart()
		}
		if err := request(clientPort); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestVlessEncryptionStaleTicket(t *testing.T) {
	tcpServer := tcp.Server{MsgProcessor: xor}
	dest, err := tcpServer.Start()
	common.Must(err)
	defer tcpServer.Close()
	forEachFlow(t, func(t *testing.T, flow string) {
		testTicket(t, flow, dest, func(port net.Port) error {
			return testTCPConn(port, 1024, time.Second*10)()
		})
	})
}

// upload sends size random bytes in chunks, then EOF, to a target that answers only after the last byte.
func upload(port net.Port, size, chunk int, pause time.Duration) error {
	conn, err := net.Dial("tcp", net.TCPDestination(net.LocalHostIP, port).NetAddr())
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	payload := make([]byte, size)
	common.Must2(rand.Read(payload))
	go func() {
		for part := range slices.Chunk(payload, chunk) {
			conn.Write(part)
			time.Sleep(pause)
		}
		conn.(*net.TCPConn).CloseWrite()
	}()
	answer := make([]byte, size)
	if n, err := io.ReadFull(conn, answer); err != nil {
		return fmt.Errorf("%d of %d bytes came back: %w", n, size, err)
	}
	if !bytes.Equal(answer, payload) {
		return errors.New("the target got other bytes than were sent")
	}
	return nil
}

func uploadTarget(t *testing.T, size int) net.Destination {
	return listenLocal(t, func(conn net.Conn) {
		b := make([]byte, size)
		if _, err := io.ReadFull(conn, b); err == nil {
			conn.Write(b)
		}
	})
}

func TestVlessEncryptionUploadOnValidTicket(t *testing.T) {
	const size = 1024 * 1024
	forEachFlow(t, func(t *testing.T, flow string) {
		clientPort, _ := startVlessEncryption(t, flow, uploadTarget(t, size))
		for i := range 3 {
			if err := upload(clientPort, size, size, 0); err != nil {
				t.Fatalf("upload %d: %v", i+1, err)
			}
		}
	})
}

func TestVlessEncryptionUploadOnStaleTicket(t *testing.T) {
	const size = 60000
	forEachFlow(t, func(t *testing.T, flow string) {
		testTicket(t, flow, uploadTarget(t, size), func(port net.Port) error {
			return upload(port, size, size, 0)
		})
	})
}

// Here the ticket is refused halfway through the upload.
func TestVlessEncryptionSlowUploadOnStaleTicket(t *testing.T) {
	const size = 60000
	forEachFlow(t, func(t *testing.T, flow string) {
		testTicket(t, flow, uploadTarget(t, size), func(port net.Port) error {
			return upload(port, size, 3000, 10*time.Millisecond)
		})
	})
}

func TestVlessEncryptionTargetSpeaksFirst(t *testing.T) {
	const banner, reply = "220 ready", "HELO"
	forEachFlow(t, func(t *testing.T, flow string) {
		dest := listenLocal(t, func(conn net.Conn) {
			io.WriteString(conn, banner)
			io.CopyN(conn, conn, int64(len(reply)))
		})
		testTicket(t, flow, dest, func(port net.Port) error {
			conn, err := net.Dial("tcp", net.TCPDestination(net.LocalHostIP, port).NetAddr())
			if err != nil {
				return err
			}
			defer conn.Close()
			for _, want := range []string{banner, reply} {
				got, err := readFrom2(conn, 5*time.Second, len(want))
				if err != nil {
					return err
				}
				if string(got) != want {
					return fmt.Errorf("got %q, want %q", got, want)
				}
				io.WriteString(conn, reply)
			}
			return nil
		})
	})
}
