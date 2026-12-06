package tcp

import (
	"context"
	gotls "crypto/tls"
	"strings"
	"time"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// Listener is an internet.Listener that listens for TCP connections.
type Listener struct {
	ctx            context.Context
	cancel         context.CancelFunc
	listener       net.Listener
	tlsConfig      *gotls.Config
	realityConfig  *goreality.Config
	authConfig     internet.ConnectionAuthenticator
	config         *Config
	addConn        internet.ConnHandler
	socketSettings *internet.SocketConfig
}

// ListenTCP creates a new Listener based on configurations.
func ListenTCP(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	l := &Listener{addConn: handler}
	tcpSettings := streamSettings.ProtocolSettings.(*Config)
	l.config = tcpSettings
	if l.config != nil {
		if streamSettings.SocketSettings == nil {
			streamSettings.SocketSettings = &internet.SocketConfig{}
		}
		streamSettings.SocketSettings.AcceptProxyProtocol = l.config.AcceptProxyProtocol || streamSettings.SocketSettings.AcceptProxyProtocol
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
		return nil, errors.New("failed to listen ", addr.Network(), " on ", address, ":", port).Base(err)
	}
	errors.LogInfo(ctx, "listening ", addr.Network(), " on ", address, ":", port)

	if streamSettings.SocketSettings != nil && streamSettings.SocketSettings.AcceptProxyProtocol {
		errors.LogWarning(ctx, "accepting PROXY protocol")
	}

	l.listener = listener

	if config := tls.ConfigFromStreamSettings(streamSettings); config != nil {
		l.tlsConfig = config.GetTLSConfig()
	}
	if config := reality.ConfigFromStreamSettings(streamSettings); config != nil {
		l.realityConfig = config.GetREALITYConfig()
		go goreality.DetectPostHandshakeRecordsLens(l.realityConfig)
	}

	if tcpSettings.HeaderSettings != nil {
		headerConfig, err := tcpSettings.HeaderSettings.GetInstance()
		if err != nil {
			_ = listener.Close()
			return nil, errors.New("invalid header settings").Base(err)
		}
		auth, err := internet.CreateConnectionAuthenticator(headerConfig)
		if err != nil {
			_ = listener.Close()
			return nil, errors.New("invalid header settings.").Base(err)
		}
		l.authConfig = auth
	}

	if port != 0 {
		l.socketSettings = streamSettings.SocketSettings
	}
	l.ctx, l.cancel = context.WithCancel(ctx)
	go l.keepAccepting()
	return l, nil
}

func (v *Listener) keepAccepting() {
	for {
		conn, err := v.listener.Accept()
		if err != nil {
			errStr := err.Error()
			if strings.Contains(errStr, "closed") {
				break
			}
			errors.LogWarningInner(v.ctx, err, "failed to accepted raw connections")
			if strings.Contains(errStr, "too many") {
				time.Sleep(time.Millisecond * 500)
			}
			continue
		}

		go v.handle(conn)
	}
}

func (v *Listener) handle(conn net.Conn) {
	closeRaw := conn.Close
	stop := context.AfterFunc(v.ctx, func() { _ = closeRaw() })
	defer stop()

	ctx := internet.CaptureOriginalDestination(v.ctx, conn, v.socketSettings)
	if v.tlsConfig != nil {
		conn = tls.Server(conn, v.tlsConfig)
	} else if v.realityConfig != nil {
		realityConn, err := reality.Server(ctx, conn, v.realityConfig)
		if err != nil {
			_ = closeRaw()
			errors.LogInfo(ctx, err.Error())
			return
		}
		conn = realityConn
	}
	if v.authConfig != nil {
		conn = v.authConfig.Server(conn)
	}
	if stop() {
		v.addConn(ctx, conn)
	}
}

// Addr implements internet.Listener.Addr.
func (v *Listener) Addr() net.Addr {
	return v.listener.Addr()
}

// Close implements internet.Listener.Close.
func (v *Listener) Close() error {
	v.cancel()
	return v.listener.Close()
}

func init() {
	common.Must(internet.RegisterTransportListener(protocolName, ListenTCP))
}
