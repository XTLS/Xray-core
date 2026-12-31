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

// Listener defines a server listening for connections
type Listener struct {
	sync.Mutex
	ctx       context.Context
	sessions  map[ConnectionID]*Connection
	conn      net.PacketConn
	tlsConfig *gotls.Config
	config    *Config
	reader    PacketReader
	addConn   internet.ConnHandler
	fec       *fecOptions
	pending   []pendingLink
}

func NewListener(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, addConn internet.ConnHandler) (*Listener, error) {
	kcpSettings := streamSettings.ProtocolSettings.(*Config)

	opts, err := kcpSettings.fecOptions()
	if err != nil {
		return nil, err
	}
	if address.Family().IsDomain() && address.Domain() == "localhost" {
		address = net.LocalHostIP
	}
	if address.Family().IsDomain() {
		return nil, errors.New("domain address is not allowed for listening: ", address.Domain())
	}

	l := &Listener{
		ctx: ctx, fec: opts,
		reader:   &KCPPacketReader{},
		sessions: make(map[ConnectionID]*Connection),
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
	if l.fec != nil {
		defer payload.Release()
		l.receiveFEC(payload.Bytes(), src)
		return
	}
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
	defer l.Unlock()

	conn, found := l.sessions[id]

	if !found {
		if cmd == CommandTerminate {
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
		conn = NewConnection(ConnMetadata{
			LocalAddr:    localAddr,
			RemoteAddr:   remoteAddr,
			Conversation: conv,
		}, writer, writer, l.config)
		l.register(id, conn)
	}
	conn.Input(segments)
}

func (l *Listener) register(id ConnectionID, conn *Connection) {
	var netConn stat.Connection = conn
	if l.tlsConfig != nil {
		netConn = tls.Server(conn, l.tlsConfig)
	}

	l.addConn(l.ctx, netConn)
	l.sessions[id] = conn
}

func (l *Listener) Remove(id ConnectionID) {
	l.Lock()
	delete(l.sessions, id)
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
