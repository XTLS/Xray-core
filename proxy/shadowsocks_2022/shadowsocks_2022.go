package shadowsocks_2022

import (
	"context"
	"reflect"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	udp_proto "github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/udp"
)

type udpSessionPeer struct{ conn stat.Connection }

func (s *ServerUDPSession) dispatchPacket(ctx context.Context, conn stat.Connection, dest net.Destination,
	dispatcher routing.Dispatcher, pm policy.Manager, method *CipherMethod, packet *buf.Buffer,
) {
	s.Lock()
	if s.closed {
		s.Unlock()
		packet.Release()
		return
	}
	if s.peer == nil || !reflect.ValueOf(conn).Comparable() || s.peer.conn != conn {
		s.peer = &udpSessionPeer{conn}
	}
	if route := s.route; route != nil {
		s.timer.Update()
		s.Unlock()
		route.Dispatch(s.routeCtx, s.routeDest, packet)
		return
	}

	// The authenticated session can outlive any physical UDP peer.
	routeCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	var email string
	var level uint32
	if s.User != nil {
		email, level = s.User.Email, s.User.Level
		if inbound := session.InboundFromContext(routeCtx); inbound != nil {
			identity := *inbound
			identity.User = s.User
			routeCtx = session.ContextWithInbound(routeCtx, &identity)
		}
	}
	routeCtx = log.ContextWithAccessMessage(routeCtx, &log.AccessMessage{
		From: conn.RemoteAddr(), To: dest, Status: log.AccessAccepted, Email: email,
	})
	psk := s.UserPSK
	route := udp.NewSessionDispatcher(dispatcher, func(_ context.Context, reply *udp_proto.Packet) {
		s.reply(reply.Payload, dest, method, psk)
	}, s.Close)
	s.route, s.routeCtx, s.routeDest = route, routeCtx, dest
	s.timer = signal.CancelAfterInactivity(routeCtx, cancel, pm.ForLevel(level).Timeouts.ConnectionIdle)
	context.AfterFunc(routeCtx, s.Close)
	// The first packet seeds an empty inlet before another peer can send.
	route.Dispatch(routeCtx, dest, packet)
	s.Unlock()
}

func (s *ServerUDPSession) reply(packet *buf.Buffer, dest net.Destination, method *CipherMethod, psk []byte) {
	defer packet.Release()
	s.timer.Update()
	data := packet.Bytes()
	if method != nil {
		if packet.UDP != nil {
			dest = *packet.UDP
		}
		if err := s.EnsureServerState(method, psk); err != nil {
			return
		}
		var err error
		data, err = s.EncodeServerPacket(method, s.SessionID, dest, data)
		if err != nil {
			return
		}
		s.LastActive.Store(time.Now().Unix())
	}
	s.Lock()
	peer := s.peer
	s.Unlock()
	if peer == nil {
		return
	}
	if _, err := peer.conn.Write(data); err != nil {
		s.close(peer, 0)
	}
}

func (s *ServerUDPSession) Close() { s.close(nil, 0) }

// Retirement can be limited to a failed peer or to a session older than cutoff.
func (s *ServerUDPSession) close(peer *udpSessionPeer, cutoff int64) {
	s.Lock()
	if s.closed || (peer != nil && s.peer != peer) || (cutoff != 0 && s.LastActive.Load() >= cutoff) {
		s.Unlock()
		return
	}
	s.closed, s.peer = true, nil
	if s.manager != nil {
		s.manager.sessions.CompareAndDelete(s.SessionID, s)
	}
	route, timer := s.route, s.timer
	s.Unlock()
	if route != nil {
		route.RemoveRay()
		timer.SetTimeout(0)
	}
}

// ResetTCPConn sets SO_LINGER to 0 per SIP022 §3.1.4 to consistently send RST on close
// when handshake or header validation fails.
func ResetTCPConn(conn net.Conn) {
	rawConn, _, _ := proxy.UnwrapRawConn(conn)
	if tcpConn, ok := rawConn.(*net.TCPConn); ok {
		_ = tcpConn.SetLinger(0)
	}
}

const (
	HeaderTypeClient              = 0
	HeaderTypeServer              = 1
	MaxPaddingLength              = 900
	PacketNonceSize               = 24
	MaxPacketSize                 = 65535
	RequestHeaderFixedChunkLength = 1 + 8 + 2 // Type (1B) + Timestamp (8B) + VarHeaderLen (2B)
	PacketMinimalHeaderSize       = 30
	StreamNonceSize               = 12
	AESBlockSize                  = 16
	AEADTagSize                   = 16
)

var zeroPadding [MaxPaddingLength]byte

const (
	MethodAES128GCM        = "2022-blake3-aes-128-gcm"
	MethodAES256GCM        = "2022-blake3-aes-256-gcm"
	MethodChaCha20Poly1305 = "2022-blake3-chacha20-poly1305"
)

var (
	ErrBadKey            = errors.New("bad key")
	ErrBadHeaderType     = errors.New("bad header type")
	ErrBadTimestamp      = errors.New("bad timestamp")
	ErrSaltNotUnique     = errors.New("salt not unique")
	ErrPacketIdNotUnique = errors.New("packet id not unique")
	ErrPacketTooShort    = errors.New("packet too short")
	ErrPacketTooLarge    = errors.New("packet too large")
	ErrNoPadding         = errors.New("bad request: missing payload or padding")
	ErrInvalidRequest    = errors.New("invalid request")
)
