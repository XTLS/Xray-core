package hysteria

import (
	"context"
	gotls "crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestListenerTLSHandshake(t *testing.T) {
	ct, _ := cert.MustGenerate(nil, cert.DNSNames("localhost"))
	leaf, err := x509.ParseCertificate(ct.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l, err := Listen(ctx, net.LocalHostIP, 0, &internet.MemoryStreamConfig{ProtocolSettings: &Config{Auth: "test"}, SecuritySettings: &tls.Config{Certificate: []*tls.Certificate{tls.ParseCertificate(ct)}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := quic.DialAddr(ctx, l.Addr().String(), &gotls.Config{RootCAs: roots, ServerName: "localhost", NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	if !c.ConnectionState().TLS.HandshakeComplete {
		t.Error("incomplete TLS handshake")
	}
}
