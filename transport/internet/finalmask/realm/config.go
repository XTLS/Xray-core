package realm

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewConnClient(ctx, c, conn, dest, dialer)
}

func (c *Config) WrapPacketConnServer(ctx context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConnServer(ctx, c, conn)
}

func realmIPMode(mode string) (AddrFamily, string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "dual":
		return AddrFamilyAny, "udp", nil
	case "v4":
		return AddrFamilyIPv4, "udp4", nil
	case "v6":
		return AddrFamilyIPv6, "udp6", nil
	default:
		return AddrFamilyAny, "", fmt.Errorf("invalid ipMode %q (expected v4, v6, or dual)", mode)
	}
}

func (c *Config) realmHTTPClient() *http.Client {
	var tlsConfig *tls.Config
	if c.TlsConfig != nil {
		tlsConfig = c.TlsConfig.GetTLSConfig()
	}
	if c.Insecure {
		if tlsConfig == nil {
			tlsConfig = &tls.Config{}
		} else {
			tlsConfig = tlsConfig.Clone()
		}
		tlsConfig.InsecureSkipVerify = true
	}
	if tlsConfig == nil {
		return nil
	}
	var base *http.Transport
	if defaultTransport, ok := http.DefaultTransport.(*http.Transport); ok {
		base = defaultTransport.Clone()
	} else {
		base = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	base.TLSClientConfig = tlsConfig
	return &http.Client{Transport: base}
}
