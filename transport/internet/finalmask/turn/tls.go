package turn

import (
	"context"
	gotls "crypto/tls"

	"github.com/pion/dtls/v3"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func (s endpoint) securityConfig() *gotls.Config {
	if s.tlsConfig == nil {
		return &gotls.Config{ServerName: s.host, NextProtos: []string{"stun.turn"}}
	}
	return s.tlsConfig.GetTLSConfig(tls.WithOverrideName(s.host), tls.WithNextProto("stun.turn"))
}

func (s endpoint) dialStream(ctx context.Context, fm *internet.FinalMask, dest net.Destination) (net.Conn, error) {
	conn, err := fm.DialBaseTCP(ctx, dest)
	if err != nil || !s.secure {
		return conn, err
	}
	client := gotls.Client(conn, s.securityConfig())
	if err := client.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return client, nil
}

func (s endpoint) wrapDTLS(ctx context.Context, sock net.PacketConn, addr net.Addr) (net.PacketConn, net.Addr, error) {
	if sock == nil || addr == nil {
		if sock != nil {
			_ = sock.Close()
		}
		return nil, nil, errors.New("turn: missing DTLS socket or server address")
	}
	config := s.securityConfig()
	opts := []dtls.ClientOption{
		dtls.WithServerName(config.ServerName),
		dtls.WithRootCAs(config.RootCAs),
		dtls.WithSupportedProtocols(config.NextProtos...),
	}
	if config.VerifyPeerCertificate != nil {
		opts = append(opts, dtls.WithVerifyPeerCertificate(config.VerifyPeerCertificate),
			dtls.WithInsecureSkipVerify(config.InsecureSkipVerify))
	}
	if config.KeyLogWriter != nil {
		opts = append(opts, dtls.WithKeyLogWriter(config.KeyLogWriter))
	}
	conn, err := dtls.ClientWithOptions(sock, addr, opts...)
	if err != nil {
		_ = sock.Close()
		return nil, nil, err
	}
	// A proxy socket may ignore the read deadline Pion uses to cancel I/O.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	err = conn.HandshakeContext(ctx)
	if !stop() {
		return nil, nil, ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return &internet.FakePacketConn{Conn: conn}, addr, nil
}
