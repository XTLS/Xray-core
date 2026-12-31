package tsubasa

import (
	"context"
	"sync"

	proxyman "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
	"github.com/xtls/xray-core/proxy/tsubasa/tunnel"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Server is a Tsubasa inbound. It opens its own UDP socket.
type Server struct {
	ctx        context.Context
	parent     *proxyman.AlwaysOnInboundHandler
	dispatcher routing.Dispatcher
	config     *ServerConfig

	mu     sync.Mutex
	users  users
	tunnel *tunnel.Server
	closed bool
}

// NewServer creates a Tsubasa inbound.
func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	s := &Server{
		ctx:        ctx,
		parent:     proxyman.FromContext(ctx),
		dispatcher: runtime.MustFromContext(ctx).Dispatcher,
		config:     config,
	}
	for _, user := range config.Users {
		u, err := user.ToMemoryUser()
		if err != nil {
			return nil, errors.New("Tsubasa: failed to get user").Base(err)
		}
		if s.users, _, err = s.users.add(u); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Network implements proxy.Inbound.
func (*Server) Network() []net.Network {
	return []net.Network{}
}

// Process implements proxy.Inbound.
func (*Server) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}

// Start implements common.Runnable.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.tunnel != nil {
		return nil
	}
	source := s.parent.Source
	if source.Address.Family().IsDomain() {
		return errors.New("Tsubasa: address is domain")
	}
	conn, err := s.parent.StreamSettings.FinalMask.ListenUDP(s.ctx, &net.UDPAddr{IP: source.Address.IP(), Port: int(source.Port)})
	if err != nil {
		return errors.New("Tsubasa: failed to listen on ", source.NetAddr()).Base(err)
	}
	growBuffers(conn)
	if s.parent.UplinkCounter != nil || s.parent.DownlinkCounter != nil {
		conn = &wireguard.PacketCounterConnection{
			PacketConn:   conn,
			ReadCounter:  s.parent.UplinkCounter,
			WriteCounter: s.parent.DownlinkCounter,
		}
	}
	s.tunnel = tunnel.NewServer(conn, tunnel.ServerConfig{
		MTU:     int(s.config.Mtu),
		Limiter: tunnel.NewLimiter(s.config.MaxRate),
		Handler: s.handle,
		Site:    s.config.Site,
		DialSite: func(ctx context.Context, site string) (net.Conn, error) {
			destination, err := net.ParseDestination("udp:" + site)
			if err != nil {
				return nil, err
			}
			return internet.DialSystem(ctx, destination, nil)
		},
	})
	for _, user := range s.users {
		s.tunnel.AddUser(user)
	}
	go func() {
		if err := s.tunnel.Run(); err != nil && s.ctx.Err() == nil {
			errors.LogErrorInner(s.ctx, err, "Tsubasa: stopped serving")
		}
	}()
	errors.LogInfo(s.ctx, "Tsubasa: listening on ", conn.LocalAddr())
	return nil
}

// Close implements common.Closable.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.tunnel == nil {
		return nil
	}
	return s.tunnel.Close()
}

// AddUser implements proxy.UserManager.
func (s *Server) AddUser(_ context.Context, user *protocol.MemoryUser) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, added, err := s.users.add(user)
	if err != nil {
		return err
	}
	s.users = all
	if s.tunnel != nil {
		s.tunnel.AddUser(added)
	}
	return nil
}

// RemoveUser implements proxy.UserManager.
func (s *Server) RemoveUser(_ context.Context, email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	user := s.users.byEmail(email)
	if email == "" || user == nil {
		return errors.New("Tsubasa: user ", email, " not found")
	}
	var left users
	for _, u := range s.users {
		if u != user {
			left = append(left, u)
		}
	}
	s.users = left
	if s.tunnel != nil {
		s.tunnel.RemoveUser(user)
	}
	return nil
}

// GetUser implements proxy.UserManager.
func (s *Server) GetUser(_ context.Context, email string) *protocol.MemoryUser {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.users.byEmail(email); u != nil {
		return memoryUser(u)
	}
	return nil
}

// GetUsers implements proxy.UserManager.
func (s *Server) GetUsers(context.Context) (all []*protocol.MemoryUser) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		all = append(all, memoryUser(u))
	}
	return all
}

// GetUsersCount implements proxy.UserManager.
func (s *Server) GetUsersCount(context.Context) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int64(len(s.users))
}

// handle dispatches a stream that a user has opened.
func (s *Server) handle(stream *tunnel.Stream, by *tunnel.User, from net.Addr) {
	defer closeStream(stream)
	user := memoryUser(by)
	source := net.DestinationFromAddr(from)

	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	ctx = c.ContextWithID(ctx, session.NewID())
	ctx = session.ContextWithInbound(ctx, &session.Inbound{
		Name:          "tsubasa",
		Tag:           s.parent.Tag,
		CanSpliceCopy: 3,
		Source:        source,
		Gateway:       s.parent.Source,
		User:          user,
	})
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: s.parent.SniffingRequest})
	ctx = session.SubContextFromMuxInbound(ctx)

	network := "tcp:"
	if stream.IsFlow() {
		network = "udp:"
	}
	target, err := net.ParseDestination(network + stream.Target())
	if err != nil || target.Port == 0 {
		log.Record(&log.AccessMessage{From: source, To: "", Status: log.AccessRejected, Reason: errors.New("invalid target"), Email: user.Email})
		stream.Abort()
		return
	}
	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   source,
		To:     target,
		Status: log.AccessAccepted,
		Email:  user.Email,
	})
	errors.LogInfo(ctx, "received request for ", target, " from ", source)

	link := &buf.Link{
		Reader: &buf.TimeoutWrapperReader{Reader: streamReader{stream}},
		Writer: streamWriter{stream},
	}
	if stream.IsFlow() {
		link.Writer = &flowWriter{streamWriter{stream}, target}
	}
	if err := s.dispatcher.DispatchLink(ctx, target, link); err != nil {
		errors.LogInfoInner(ctx, err, "connection ends")
		stream.Abort()
	}
}

// streamReader and streamWriter are the two directions of a stream, which can be closed separately.
type streamReader struct{ stream *tunnel.Stream }

func (r streamReader) ReadMultiBuffer() (buf.MultiBuffer, error) { return r.stream.ReadMultiBuffer() }
func (r streamReader) Interrupt()                                { r.stream.CloseRead() }

type streamWriter struct{ stream *tunnel.Stream }

func (w streamWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.stream.WriteMultiBuffer(mb)
}
func (w streamWriter) Interrupt() { w.stream.Abort() }

func (w streamWriter) Close() error {
	w.stream.CloseWrite()
	return nil
}

// flowWriter drops datagrams that do not come from the target of the flow, because the client could not tell
// them apart.
type flowWriter struct {
	streamWriter
	target net.Destination
}

func (w *flowWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	kept := mb[:0]
	for _, b := range mb {
		if b.UDP != nil && w.target.Address.Family().IsIP() && b.UDP.Address.Family().IsIP() &&
			(b.UDP.Port != w.target.Port || !b.UDP.Address.IP().Equal(w.target.Address.IP())) {
			b.Release()
			continue
		}
		b.UDP = nil
		kept = append(kept, b)
	}
	return w.streamWriter.WriteMultiBuffer(kept)
}

func (l Look) look() encoding.Look {
	switch l {
	case Look_None:
		return encoding.LookNone
	case Look_ObfsTls:
		return encoding.LookRecord
	case Look_Quic:
		return encoding.LookQUIC
	}
	return encoding.LookObfs
}
