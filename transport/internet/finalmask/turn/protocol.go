package turn

import (
	"context"
	"encoding/binary"
	"io"
	"net/url"
	"strings"

	"github.com/pion/stun/v4"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type endpoint struct {
	host      string
	port      net.Port
	tcp       bool
	secure    bool
	tlsConfig *tls.Config
}

func (s endpoint) address() string {
	return net.JoinHostPort(s.host, s.port.String())
}

// ParseServer normalizes the TURN server address and preserves its transport.
func ParseServer(raw string) (string, error) {
	s, err := (&Server{Server: raw}).endpoint()
	if err != nil {
		return "", err
	}
	switch {
	case s.secure && !s.tcp:
		return "turns:" + s.address() + "?transport=udp", nil
	case s.secure:
		return "turns:" + s.address(), nil
	case s.tcp:
		return "turn:" + s.address() + "?transport=tcp", nil
	default:
		return s.address(), nil
	}
}

func (server *Server) endpoint() (endpoint, error) {
	s := endpoint{port: 3478, tlsConfig: server.GetTlsConfig()}
	addr, query, _ := strings.Cut(strings.TrimSpace(server.GetServer()), "?")
	lower := strings.ToLower(addr)
	switch {
	case strings.HasPrefix(lower, "turns:"):
		addr = strings.TrimPrefix(addr[len("turns:"):], "//")
		s.secure, s.tcp = true, true
		s.port = 5349
	case strings.HasPrefix(lower, "turn:"):
		addr = strings.TrimPrefix(addr[len("turn:"):], "//")
	}
	if query != "" {
		q, err := url.ParseQuery(query)
		if err != nil || len(q) != 1 || len(q["transport"]) != 1 {
			return s, errors.New("invalid TURN query")
		}
		switch strings.ToLower(q.Get("transport")) {
		case "tcp":
			s.tcp = true
		case "udp":
			s.tcp = false
		default:
			return s, errors.New("invalid TURN transport")
		}
	}
	if strings.ContainsAny(addr, "/@# \t\r\n") {
		return s, errors.New("invalid TURN server address")
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		n, err := net.PortFromString(port)
		if err != nil || n == 0 {
			return s, errors.New("invalid TURN server port: ", port)
		}
		s.host, s.port = host, n
	} else {
		s.host = addr
		if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
			s.host = addr[1 : len(addr)-1]
		}
	}
	if s.host == "" || strings.ContainsAny(s.host, "[]") || (strings.Contains(s.host, ":") && net.ParseIP(s.host) == nil) {
		return s, errors.New("invalid TURN server host: ", s.host)
	}
	return s, nil
}

func (s endpoint) dial(ctx context.Context, fm *internet.FinalMask) (net.PacketConn, net.Addr, error) {
	host := net.ParseAddress(s.host)
	if !s.tcp {
		conn, addr, err := fm.DialBaseUDP(ctx, net.UDPDestination(host, s.port))
		if err != nil || !s.secure {
			return conn, addr, err
		}
		return s.wrapDTLS(ctx, conn, addr)
	}
	conn, err := s.dialStream(ctx, fm, net.TCPDestination(host, s.port))
	if err != nil {
		return nil, nil, err
	}
	return &streamConn{Conn: conn}, conn.RemoteAddr(), nil
}

// Pion v5.1.5's STUNConn waits for nine bytes even for complete eight-byte
// ChannelData frames. Read exactly one padded frame, including short datagrams.
type streamConn struct{ net.Conn }

func (c *streamConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if len(b) < 4 {
		return 0, nil, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(c, b[:4]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	switch b[0] >> 6 {
	case 0:
		n += 20
	case 1:
		n = 4 + ((n + 3) &^ 3)
	default:
		return 0, nil, errors.New("invalid TURN frame")
	}
	if n > len(b) {
		return 0, nil, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(c, b[4:n]); err != nil {
		return 0, nil, err
	}
	return n, c.RemoteAddr(), nil
}

func (c *streamConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return c.Write(b)
}

// Pion refreshes the lifetime granted by the server but doesn't expose a
// requested lifetime. Add it before MESSAGE-INTEGRITY on Allocate only.
type lifetimeConn struct {
	net.PacketConn
	server  *Server
	seconds uint32
}

func (c *lifetimeConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) < 20 || binary.BigEndian.Uint16(b) != stun.NewType(stun.MethodAllocate, stun.ClassRequest).Value() {
		return c.PacketConn.WriteTo(b, addr)
	}
	m := &stun.Message{Raw: b}
	if err := m.Decode(); err != nil {
		return 0, err
	}
	req, err := stun.Build(m.Type, stun.NewTransactionIDSetter(m.TransactionID))
	if err != nil {
		return 0, err
	}
	for _, attr := range m.Attributes {
		switch attr.Type {
		case stun.AttrMessageIntegrity, stun.AttrFingerprint, stun.AttrLifetime:
			continue
		}
		req.Add(attr.Type, attr.Value)
	}
	req.Add(stun.AttrLifetime, binary.BigEndian.AppendUint32(nil, c.seconds))
	if m.Contains(stun.AttrMessageIntegrity) {
		realm, err := m.Get(stun.AttrRealm)
		if err != nil {
			return 0, err
		}
		key := stun.NewLongTermIntegrity(c.server.Username, string(realm), c.server.Password)
		if err := key.AddTo(req); err != nil {
			return 0, err
		}
	}
	if err := stun.Fingerprint.AddTo(req); err != nil {
		return 0, err
	}
	if _, err := c.PacketConn.WriteTo(req.Raw, addr); err != nil {
		return 0, err
	}
	return len(b), nil
}
