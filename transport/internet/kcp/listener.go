package kcp

import (
	"context"
	gotls "crypto/tls"
	"sync"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type ConnectionID struct {
	Remote net.Address
	Port   net.Port
	Conv   uint16
}

// session feeds one connection from its own goroutine. Input waits while the connection
// is sending, and the listener's only reader must not wait with it.
type session struct {
	*Connection
	input chan []Segment
	done  chan struct{}
}

func (s *session) run() {
	for {
		select {
		case segments := <-s.input:
			s.Input(segments)
		case <-s.done:
			return
		}
	}
}

// Listener defines a server listening for connections
type Listener struct {
	sync.Mutex
	ctx       context.Context
	sessions  map[ConnectionID]*session
	conn      net.PacketConn
	tlsConfig *gotls.Config
	config    *Config
	reader    PacketReader
	addConn   internet.ConnHandler
}

func NewListener(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, addConn internet.ConnHandler) (*Listener, error) {
	kcpSettings := streamSettings.ProtocolSettings.(*Config)

	if address.Family().IsDomain() && address.Domain() == "localhost" {
		address = net.LocalHostIP
	}
	if address.Family().IsDomain() {
		return nil, errors.New("domain address is not allowed for listening: ", address.Domain())
	}

	l := &Listener{
		ctx:      ctx,
		reader:   &KCPPacketReader{},
		sessions: make(map[ConnectionID]*session),
		config:   kcpSettings,
		addConn:  addConn,
	}

	if config := tls.ConfigFromStreamSettings(streamSettings); config != nil {
		l.tlsConfig = config.GetTLSConfig()
	}

	addr := &net.UDPAddr{IP: address.IP(), Port: int(port)}
	var fm internet.FinalMask
	if streamSettings != nil {
		fm = streamSettings.FinalMask
	}
	conn, err := fm.ListenUDP(ctx, addr)
	if err != nil {
		return nil, err
	}
	l.Lock()
	l.conn = conn
	l.Unlock()
	errors.LogInfo(ctx, "listening on ", address, ":", port)

	go l.handlePackets()

	return l, nil
}

func (l *Listener) handlePackets() {
	for {
		payload := buf.New()
		n, addr, err := l.conn.ReadFrom(payload.Extend(buf.Size))
		if err != nil {
			payload.Release()
			return
		}
		payload.Resize(0, int32(n))
		l.OnReceive(payload, net.DestinationFromAddr(addr))
	}
}

func (l *Listener) OnReceive(payload *buf.Buffer, src net.Destination) {
	segments := l.reader.Read(payload.Bytes())
	payload.Release()

	if len(segments) == 0 {
		errors.LogInfo(l.ctx, "discarding invalid payload from ", src)
		return
	}

	conv := segments[0].Conversation()
	cmd := segments[0].Command()

	id := ConnectionID{
		Remote: src.Address,
		Port:   src.Port,
		Conv:   conv,
	}

	l.Lock()
	s, found := l.sessions[id]

	if !found {
		if cmd == CommandTerminate {
			l.Unlock()
			return
		}
		remoteAddr := &net.UDPAddr{
			IP:   src.Address.IP(),
			Port: int(src.Port),
		}
		writer := &Writer{
			id:       id,
			conn:     l.conn,
			dest:     remoteAddr,
			listener: l,
		}
		localAddr := l.conn.LocalAddr()
		conn := NewConnection(ConnMetadata{
			LocalAddr:    localAddr,
			RemoteAddr:   remoteAddr,
			Conversation: conv,
		}, writer, writer, l.config)
		var netConn stat.Connection = conn
		if l.tlsConfig != nil {
			netConn = tls.Server(conn, l.tlsConfig)
		}

		l.addConn(l.ctx, netConn)
		s = &session{Connection: conn, input: make(chan []Segment, 128), done: make(chan struct{})}
		l.sessions[id] = s
		go s.run()
	}
	l.Unlock()

	select {
	case s.input <- segments:
	default: // full, the peer sends them again
		for _, seg := range segments {
			seg.Release()
		}
	}
}

func (l *Listener) Remove(id ConnectionID) {
	l.Lock()
	if s, found := l.sessions[id]; found {
		close(s.done)
		delete(l.sessions, id)
	}
	l.Unlock()
}

// Close stops listening on the UDP address. Already Accepted connections are not closed.
func (l *Listener) Close() error {
	l.conn.Close()

	l.Lock()
	defer l.Unlock()

	for _, conn := range l.sessions {
		go conn.Terminate()
	}

	return nil
}

func (l *Listener) ActiveConnections() int {
	l.Lock()
	defer l.Unlock()

	return len(l.sessions)
}

// Addr returns the listener's network address, The Addr returned is shared by all invocations of Addr, so do not modify it.
func (l *Listener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

type Writer struct {
	id       ConnectionID
	dest     *net.UDPAddr
	conn     net.PacketConn
	listener *Listener
}

func (w *Writer) Write(payload []byte) (int, error) {
	return w.conn.WriteTo(payload, w.dest)
}

func (w *Writer) Close() error {
	w.listener.Remove(w.id)
	return nil
}

func ListenKCP(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, addConn internet.ConnHandler) (internet.Listener, error) {
	return NewListener(ctx, address, port, streamSettings, addConn)
}
