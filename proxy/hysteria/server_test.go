package hysteria

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/stat"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestListenerContext(t *testing.T) {
	server := &Server{validator: account.NewValidator()}
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx := server.ListenerContext(parent)
	if got := hysteria.ValidatorFromContext(ctx); got != server.validator {
		t.Fatalf("validator = %p, want %p", got, server.validator)
	}
	cancel()
	if err := ctx.Err(); err != context.Canceled {
		t.Fatalf("listener context error = %v, want canceled", err)
	}
}

type dispatchLinkFunc struct {
	routing.Dispatcher
	dispatchLink func(context.Context, net.Destination, *transport.Link) error
}

func (d dispatchLinkFunc) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	return d.dispatchLink(ctx, dest, link)
}

func TestProcessAuthenticatedUser(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	server := &Server{validator: account.NewValidator(), policyManager: policy.DefaultManager{}}
	user := &protocol.MemoryUser{
		Email: "test@example.com",
		Level: 1,
		Account: &account.MemoryAccount{
			Auth: "test-password",
			VR:   1234,
		},
	}
	if err := server.AddUser(ctx, user); err != nil {
		t.Fatal(err)
	}

	type result struct {
		isUDP bool
		dest  net.Destination
		err   error
	}
	results := make(chan result, 2)
	ct, _ := cert.MustGenerate(nil, cert.DNSNames("localhost"))
	roots := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(ct.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(parsed)
	serverCert := xtls.ParseCertificate(ct)
	serverCert.OneTimeLoading = true
	const target = "example.com:443"
	const payload = "hello"
	listener, err := hysteria.Listen(server.ListenerContext(ctx), net.LocalHostIP, 0, &internet.MemoryStreamConfig{
		ProtocolSettings: &hysteria.Config{UdpIdleTimeout: 30},
		SecuritySettings: &xtls.Config{Certificate: []*xtls.Certificate{serverCert}},
		QuicParams:       &internet.QuicParams{Congestion: "reno"},
	}, func(ctx context.Context, conn stat.Connection) {
		go func() {
			defer conn.Close()
			_, isUDP := conn.(*hysteria.InterConn)
			inbound := &session.Inbound{}
			ctx = session.Update(ctx, func(s *session.Session) { s.Inbound = inbound })
			var dest net.Destination
			dispatcher := dispatchLinkFunc{dispatchLink: func(ctx context.Context, target net.Destination, link *transport.Link) error {
				dest = target
				if isUDP {
					packet, err := link.Reader.ReadMultiBuffer()
					if err != nil {
						return err
					}
					defer buf.ReleaseMulti(packet)
					if got := packet.String(); got != payload {
						return fmt.Errorf("UDP payload = %q, want %q", got, payload)
					}
				}
				if hysteria.UserFromContext(ctx) != user || inbound.User != user {
					return fmt.Errorf("authenticated user not carried through Process")
				}
				if inbound.VlessRoute != 1234 {
					return fmt.Errorf("VlessRoute = %d, want 1234", inbound.VlessRoute)
				}
				return nil
			}}
			err := server.Process(ctx, net.Network_TCP, conn, dispatcher)
			results <- result{isUDP: isUDP, dest: dest, err: err}
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		RootCAs: roots, ServerName: "localhost", NextProtos: []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	h3 := &http3.Transport{}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+hysteria.URLHost+hysteria.URLPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(hysteria.RequestHeaderAuth, user.Account.(*account.MemoryAccount).Auth)
	resp, err := h3.NewClientConn(conn).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != hysteria.StatusAuthOK || resp.Header.Get(hysteria.ResponseHeaderUDPEnabled) != "true" {
		t.Fatalf("authentication returned status %d, UDP enabled %q", resp.StatusCode, resp.Header.Get(hysteria.ResponseHeaderUDPEnabled))
	}

	check := func(t *testing.T, isUDP bool, network net.Network) {
		t.Helper()
		select {
		case got := <-results:
			if got.err != nil {
				t.Fatal(got.err)
			}
			if got.isUDP != isUDP || got.dest.Network != network || got.dest.NetAddr() != target {
				t.Fatalf("got UDP = %t, destination = %v, want UDP = %t, destination = %v:%s", got.isUDP, got.dest, isUDP, network, target)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	t.Run("TCP stream", func(t *testing.T) {
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		if _, err := stream.Write(quicvarint.Append(nil, hysteria.FrameTypeTCPRequest)); err != nil {
			t.Fatal(err)
		}
		if err := WriteTCPRequest(stream, target); err != nil {
			t.Fatal(err)
		}
		check(t, false, net.Network_TCP)
	})
	t.Run("UDP session", func(t *testing.T) {
		msg := UDPMessage{SessionID: 1, FragCount: 1, Addr: target, Data: []byte(payload)}
		packet := make([]byte, msg.Size())
		msg.Serialize(packet)
		if err := conn.SendDatagram(packet); err != nil {
			t.Fatal(err)
		}
		check(t, true, net.Network_UDP)
	})
}
