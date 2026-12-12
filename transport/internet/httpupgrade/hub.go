package httpupgrade

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	http_proto "github.com/xtls/xray-core/common/protocol/http"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	v2tls "github.com/xtls/xray-core/transport/internet/tls"
)

type server struct {
	ctx            context.Context
	cancel         context.CancelFunc
	config         *Config
	addConn        internet.ConnHandler
	listener       net.Listener
	socketSettings *internet.SocketConfig

	mu      sync.Mutex
	pending map[net.Conn]struct{}
}

func (s *server) Close() error {
	s.cancel()
	err := s.listener.Close()
	s.mu.Lock()
	pending := s.pending
	s.pending = nil
	s.mu.Unlock()
	for conn := range pending {
		_ = conn.Close()
	}
	return err
}

func (s *server) Addr() net.Addr {
	return s.listener.Addr()
}

func (s *server) handle(conn net.Conn) {
	connCtx := internet.CaptureOriginalDestination(s.ctx, conn, s.socketSettings)
	upgradedConn, err := s.upgrade(conn)
	s.mu.Lock()
	delete(s.pending, conn)
	s.mu.Unlock()
	if err != nil || connCtx.Err() != nil {
		_ = conn.Close()
		if err != nil && connCtx.Err() == nil {
			errors.LogInfoInner(connCtx, err, "failed to handle request")
		}
		return
	}
	s.addConn(connCtx, upgradedConn)
}

// upgrade handles the HTTP upgrade and returns the connection for proxy traffic.
func (s *server) upgrade(conn net.Conn) (stat.Connection, error) {
	// Bound the time and bytes spent reading the upgrade request.
	conn.SetReadDeadline(time.Now().Add(time.Second * 4))
	defer conn.SetReadDeadline(time.Time{})
	connReader := bufio.NewReader(io.LimitReader(conn, 12288))

	req, err := http.ReadRequest(connReader)
	if err != nil {
		return nil, err
	}

	if s.config != nil {
		host := req.Host
		if len(s.config.Host) > 0 && !internet.IsValidHTTPHost(host, s.config.Host) {
			return nil, errors.New("bad host: ", host)
		}
		path := s.config.GetNormalizedPath()
		if req.URL.Path != path {
			return nil, errors.New("bad path: ", req.URL.Path)
		}
	}

	connection := strings.ToLower(req.Header.Get("Connection"))
	upgrade := strings.ToLower(req.Header.Get("Upgrade"))
	if connection != "upgrade" || upgrade != "websocket" {
		return nil, errors.New("unrecognized request")
	}
	resp := &http.Response{
		Status:     "101 Switching Protocols",
		StatusCode: 101,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{},
	}
	resp.Header.Set("Connection", "Upgrade")
	resp.Header.Set("Upgrade", "websocket")
	// respond a valid Sec-WebSocket-Accept header if received a Sec-WebSocket-Key
	if wsKey := req.Header.Get("Sec-WebSocket-Key"); wsKey != "" {
		acceptKey := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) // magic number in RFC 6455
		resp.Header.Set("Sec-WebSocket-Accept", base64.StdEncoding.EncodeToString(acceptKey[:]))
	}
	err = resp.Write(conn)
	if err != nil {
		return nil, err
	}

	remoteAddr := conn.RemoteAddr()
	var trustedXFF []string
	if s.socketSettings != nil {
		trustedXFF = s.socketSettings.TrustedXForwardedFor
	}
	remoteAddr = http_proto.ApplyTrustedXForwardedFor(req.Header, trustedXFF, remoteAddr)

	var remainData []byte
	if remainLength := connReader.Buffered(); remainLength > 0 {
		remainData = make([]byte, remainLength)
		connReader.Read(remainData)
	}
	return newConnection(conn, remoteAddr, remainData), nil
}

func (s *server) keepAccepting() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			errStr := err.Error()
			if strings.Contains(errStr, "closed") {
				break
			}
			errors.LogWarningInner(s.ctx, err, "failed to accept raw connections")
			if strings.Contains(errStr, "too many") {
				time.Sleep(time.Millisecond * 500)
			}
			continue
		}
		s.mu.Lock()
		if s.pending == nil || s.ctx.Err() != nil {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.pending[conn] = struct{}{}
		s.mu.Unlock()
		go s.handle(conn)
	}
}

func ListenHTTPUpgrade(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, addConn internet.ConnHandler) (internet.Listener, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	transportConfiguration := streamSettings.ProtocolSettings.(*Config)
	if transportConfiguration != nil {
		if streamSettings.SocketSettings == nil {
			streamSettings.SocketSettings = &internet.SocketConfig{}
		}
		streamSettings.SocketSettings.AcceptProxyProtocol = transportConfiguration.AcceptProxyProtocol || streamSettings.SocketSettings.AcceptProxyProtocol
	}
	var listener net.Listener
	var err error
	var addr net.Addr
	if port == net.Port(0) { // unix
		addr = &net.UnixAddr{Name: address.Domain(), Net: "unix"}
	} else { // tcp
		addr = &net.TCPAddr{IP: address.IP(), Port: int(port)}
	}
	if streamSettings.FinalMask != nil {
		listener, err = streamSettings.FinalMask.Listen(ctx, addr)
	} else {
		listener, err = internet.ListenSystem(ctx, addr, streamSettings.SocketSettings)
	}
	if err != nil {
		return nil, errors.New("failed to listen ", addr.Network(), "(for HttpUpgrade) on ", address, ":", port).Base(err)
	}
	errors.LogInfo(ctx, "listening ", addr.Network(), "(for HttpUpgrade) on ", address, ":", port)

	if streamSettings.SocketSettings != nil && streamSettings.SocketSettings.AcceptProxyProtocol {
		errors.LogWarning(ctx, "accepting PROXY protocol")
	}

	if config := v2tls.ConfigFromStreamSettings(streamSettings); config != nil {
		if tlsConfig := config.GetTLSConfig(); tlsConfig != nil {
			listener = tls.NewListener(listener, tlsConfig)
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	serverInstance := &server{
		ctx:            ctx,
		cancel:         cancel,
		config:         transportConfiguration,
		addConn:        addConn,
		listener:       listener,
		socketSettings: streamSettings.SocketSettings,
		pending:        make(map[net.Conn]struct{}),
	}
	go serverInstance.keepAccepting()
	return serverInstance, nil
}
