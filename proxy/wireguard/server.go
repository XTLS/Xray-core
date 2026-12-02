package wireguard

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	xtun "github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type Server struct {
	conf          *DeviceConfig
	ctx           context.Context
	policyManager policy.Manager
	dispatcher    routing.Dispatcher

	tag             string
	src             net.Destination
	sniffingRequest session.SniffingRequest
	streamSettings  *internet.MemoryStreamConfig
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter

	tun tun.Device
	dev *device.Device
	mu  sync.Mutex

	pub   [32]byte
	users *sync.Map
}

func NewServer(ctx context.Context, conf *DeviceConfig) (*Server, error) {
	v := core.MustFromContext(ctx)
	p := v.GetFeature(policy.ManagerType()).(policy.Manager)
	d := v.GetFeature(routing.DispatcherType()).(routing.Dispatcher)

	inbound := session.InboundFromContext(ctx)
	content := session.ContentFromContext(ctx)
	streamSettings := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig)
	tag := inbound.Tag
	var uplinkCounter stats.Counter
	var downlinkCounter stats.Counter
	if len(tag) > 0 && p.ForSystem().Stats.InboundUplink {
		statsManager := v.GetFeature(stats.ManagerType()).(stats.Manager)
		name := "inbound>>>" + tag + ">>>traffic>>>uplink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			uplinkCounter = c
		}
	}
	if len(tag) > 0 && p.ForSystem().Stats.InboundDownlink {
		statsManager := v.GetFeature(stats.ManagerType()).(stats.Manager)
		name := "inbound>>>" + tag + ">>>traffic>>>downlink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			downlinkCounter = c
		}
	}

	localAddresses := make([]netip.Addr, 0, len(conf.Endpoint))
	for _, localaddress := range conf.Endpoint {
		addr, err := netip.ParseAddr(localaddress)
		if err == nil {
			localAddresses = append(localAddresses, addr)
			continue
		}
		prefix, err := netip.ParsePrefix(localaddress)
		if err == nil {
			localAddresses = append(localAddresses, prefix.Addr())
			continue
		}
		return nil, err
	}

	pri := common.Must2(ParseKey(conf.SecretKey))
	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, pri)

	users := &sync.Map{}
	for _, u := range conf.Users {
		user, err := u.ToMemoryUser()
		if err != nil {
			return nil, err
		}
		users.Store(user.Account.(*MemoryAccount).Pub, user)
	}

	s := &Server{
		conf:          conf,
		ctx:           core.ToBackgroundDetachedContext(ctx),
		policyManager: p,
		dispatcher:    d,

		tag:             inbound.Tag,
		src:             inbound.Source,
		sniffingRequest: content.SniffingRequest,
		streamSettings:  streamSettings,
		uplinkCounter:   uplinkCounter,
		downlinkCounter: downlinkCounter,

		pub:   pub,
		users: users,
	}
	// The stack hands its connections to s from the first packet on, which the device delivers after Start -> dev.Up.
	tun, _, err := CreateNetTUN(localAddresses, nil, int(conf.Mtu), s)
	if err != nil {
		return nil, err
	}
	s.tun = tun
	return s, nil
}

func peerSettings(peer *MemoryAccount) string {
	var config strings.Builder
	config.WriteString("public_key=" + hex.EncodeToString(peer.Pub[:]) + "\n")
	config.WriteString("replace_allowed_ips=true\n")
	for _, address := range peer.AllowedIPs {
		config.WriteString("allowed_ip=" + address.String() + "\n")
	}
	psk := peer.PreSharedKey
	if psk == "" {
		psk = strings.Repeat("0", 64)
	}
	config.WriteString("preshared_key=" + psk + "\n")
	keepalive := peer.KeepAlive
	if keepalive == "" {
		keepalive = "0"
	}
	config.WriteString("persistent_keepalive_interval=" + keepalive + "\n")
	return config.String()
}

func removePeer(peer *MemoryAccount) string {
	return "public_key=" + hex.EncodeToString(peer.Pub[:]) + "\nremove=true\n"
}

func (s *Server) AddUser(ctx context.Context, user *protocol.MemoryUser) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev == nil {
		return errors.New("too early")
	}
	peer := user.Account.(*MemoryAccount)
	if peer.Pub == s.pub || peer.Pub == [32]byte{} {
		return errors.New("invalid public key")
	}
	if _, found := s.users.Load(peer.Pub); found || (user.Email != "" && s.GetUser(ctx, user.Email) != nil) {
		return protocol.ErrUserExists
	}
	if err := s.dev.IpcSet(peerSettings(peer)); err != nil {
		_ = s.dev.IpcSet(removePeer(peer))
		return err
	}
	s.users.Store(peer.Pub, user)
	return nil
}

func (s *Server) ReplaceUser(ctx context.Context, email string, next *protocol.MemoryUser) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev == nil {
		return errors.New("too early")
	}
	previous := s.GetUser(ctx, email)
	if previous == nil {
		return protocol.ErrUserNotFound
	}
	peer, old := next.Account.(*MemoryAccount), previous.Account.(*MemoryAccount)
	if peer.Pub == s.pub || peer.Pub == [32]byte{} {
		return errors.New("invalid public key")
	}
	config := peerSettings(peer)
	if peer.Pub != old.Pub {
		if _, found := s.users.Load(peer.Pub); found {
			return protocol.ErrUserExists
		}
		config += removePeer(old)
	}
	// The device serializes the UAPI update. Restore the old peer if applying
	// the configuration failed after changing any of its settings.
	if err := s.dev.IpcSet(config); err != nil {
		if peer.Pub != old.Pub {
			_ = s.dev.IpcSet(removePeer(peer))
		}
		if restoreErr := s.dev.IpcSet(peerSettings(old)); restoreErr != nil {
			return errors.New("failed to restore previous WireGuard peer").Base(restoreErr)
		}
		return err
	}
	if peer.Pub != old.Pub {
		s.users.Delete(old.Pub)
	}
	s.users.Store(peer.Pub, next)
	return nil
}

func (s *Server) RemoveUser(ctx context.Context, email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev == nil {
		return errors.New("too early")
	}
	if user := s.GetUser(ctx, email); user != nil {
		peer := user.Account.(*MemoryAccount)
		err := s.dev.IpcSet(removePeer(peer))
		if err != nil {
			return err
		}
		s.users.Delete(peer.Pub)
	}
	return nil
}

func (s *Server) GetUser(ctx context.Context, email string) (user *protocol.MemoryUser) {
	s.users.Range(func(key, value any) bool {
		if value.(*protocol.MemoryUser).Email == email {
			user = value.(*protocol.MemoryUser)
			return false
		}
		return true
	})
	return
}

func (s *Server) GetUserByAddr(ctx context.Context, addr netip.Addr) (user *protocol.MemoryUser) {
	s.users.Range(func(key, value any) bool {
		peer := value.(*protocol.MemoryUser).Account.(*MemoryAccount)
		for i := range peer.AllowedIPs {
			if peer.AllowedIPs[i].Contains(addr) {
				user = value.(*protocol.MemoryUser)
				return false
			}
		}
		return true
	})
	return
}

func (s *Server) GetUsers(ctx context.Context) (users []*protocol.MemoryUser) {
	s.users.Range(func(key, value interface{}) bool {
		users = append(users, value.(*protocol.MemoryUser))
		return true
	})
	return
}

func (s *Server) GetUsersCount(context.Context) (count int64) {
	s.users.Range(func(key, value interface{}) bool {
		count++
		return true
	})
	return
}

// Network implements proxy.Inbound.Network.
func (*Server) Network() []net.Network {
	return []net.Network{}
}

// Process implements proxy.Inbound.Process.
func (s *Server) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	return nil
}

// Close implements common.Closable.Close.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev != nil {
		s.dev.Close()
		s.dev = nil
		s.tun = nil
	} else if s.tun != nil {
		s.tun.Close()
		s.tun = nil
	}
	return nil
}

// Start implements common.Runnable.Start.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev != nil {
		return nil
	}
	if s.src.Address.Family().IsDomain() {
		return errors.New("address is domain")
	}
	listenFunc := func(context.Context) (net.PacketConn, error) {
		var pktConn net.PacketConn
		var err error
		if s.streamSettings.FinalMask != nil {
			pktConn, err = s.streamSettings.FinalMask.ListenPacket(context.Background(), &net.UDPAddr{IP: s.src.Address.IP(), Port: int(s.src.Port)})
		} else {
			pktConn, err = internet.ListenSystemPacket(context.Background(), &net.UDPAddr{IP: s.src.Address.IP(), Port: int(s.src.Port)}, s.streamSettings.SocketSettings)
		}
		if err != nil {
			return nil, err
		}
		if s.uplinkCounter != nil || s.downlinkCounter != nil {
			pktConn = &PacketCounterConnection{
				PacketConn:   pktConn,
				ReadCounter:  s.uplinkCounter,
				WriteCounter: s.downlinkCounter,
			}
		}
		return pktConn, nil
	}
	bind := &bind{
		listenFunc: listenFunc,
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			log.Record(&log.GeneralMessage{
				Severity: log.Severity_Debug,
				Content:  fmt.Sprintf(format, args...),
			})
		},
		Errorf: func(format string, args ...any) {
			log.Record(&log.GeneralMessage{
				Severity: log.Severity_Error,
				Content:  fmt.Sprintf(format, args...),
			})
		},
	}
	dev := device.NewDevice(s.tun, bind, logger)
	var cfg strings.Builder
	cfg.WriteString("private_key=" + s.conf.SecretKey + "\n")
	s.users.Range(func(key, value any) bool {
		peer := value.(*protocol.MemoryUser).Account.(*MemoryAccount)
		cfg.WriteString("public_key=" + hex.EncodeToString(peer.Pub[:]) + "\n")
		for i := range peer.AllowedIPs {
			cfg.WriteString("allowed_ip=" + peer.AllowedIPs[i].String() + "\n")
		}
		if peer.PreSharedKey != "" {
			cfg.WriteString("preshared_key=" + peer.PreSharedKey + "\n")
		}
		if peer.KeepAlive != "" {
			cfg.WriteString("persistent_keepalive_interval=" + peer.KeepAlive + "\n")
		}
		return true
	})
	err := dev.IpcSet(cfg.String())
	if err != nil {
		return err
	}
	err = dev.Up()
	if err != nil {
		return err
	}
	s.dev = dev
	return nil
}

func (s *Server) HandleConnection(conn net.Conn, dest net.Destination) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	ctx = c.ContextWithID(ctx, session.NewID())

	remote := conn.RemoteAddr()
	if remote == nil {
		errors.LogError(context.Background(), "nil remote")
		return
	}

	var addr netip.Addr
	switch v := remote.(type) {
	case *net.TCPAddr:
		addr, _ = netip.AddrFromSlice(v.IP)
	case *net.UDPAddr:
		addr, _ = netip.AddrFromSlice(v.IP)
	default:
		errors.LogError(context.Background(), "invalid addr type ", reflect.TypeOf(v))
		return
	}

	user := s.GetUserByAddr(context.TODO(), addr)
	if user == nil {
		errors.LogError(context.Background(), "nil user form ", remote, " to ", dest)
		return
	}

	source := net.DestinationFromAddr(remote)
	inbound := session.Inbound{
		Name:          "wireguard",
		Tag:           s.tag,
		CanSpliceCopy: 3,
		Source:        source,
		User:          user,
	}

	ctx = session.ContextWithInbound(ctx, &inbound)
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: s.sniffingRequest,
	})
	ctx = session.SubContextFromMuxInbound(ctx)

	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   inbound.Source,
		To:     dest,
		Status: log.AccessAccepted,
		Reason: "",
	})
	errors.LogInfo(ctx, "processing from ", source, " to ", dest)

	writer := buf.NewWriter(conn)
	if dest.Network == net.Network_TCP {
		writer = &xtun.TCPWriter{Writer: writer}
	}
	link := &transport.Link{
		Reader: &buf.TimeoutWrapperReader{Reader: buf.NewReader(conn)},
		Writer: writer,
	}
	if err := s.dispatcher.DispatchLink(ctx, dest, link); err != nil {
		errors.LogError(ctx, errors.New("connection closed").Base(err))
	}
}

func ParseKey(str string) (*[32]byte, error) {
	slice, err := hex.DecodeString(str)
	if err != nil {
		return nil, err
	}
	if len(slice) != 32 {
		return nil, errors.New("len(slice) != 32")
	}
	return (*[32]byte)(slice), nil
}
