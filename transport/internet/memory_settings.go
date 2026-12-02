package internet

import (
	"context"
	"reflect"
	"slices"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

// CloneSocketConfig returns a deep copy of SocketConfig so runtime mutations do not affect caller-owned configs.
func CloneSocketConfig(s *SocketConfig) *SocketConfig {
	if s == nil {
		return nil
	}
	cp := *s
	if s.CustomSockopt != nil {
		cp.CustomSockopt = make([]*CustomSockopt, len(s.CustomSockopt))
		for i, opt := range s.CustomSockopt {
			if opt != nil {
				optCopy := *opt
				cp.CustomSockopt[i] = &optCopy
			}
		}
	}
	if s.HappyEyeballs != nil {
		he := *s.HappyEyeballs
		cp.HappyEyeballs = &he
	}
	cp.TrustedXForwardedFor = slices.Clone(s.TrustedXForwardedFor)
	return &cp
}

// MemoryStreamConfig is a parsed form of StreamConfig.
type MemoryStreamConfig struct {
	Destination      *net.Destination
	ProtocolName     string
	ProtocolSettings interface{}
	SecurityType     string
	SecuritySettings interface{}
	FinalMask        *finalmask.FinalMask
	QuicParams       *QuicParams
	SocketSettings   *SocketConfig
	DownloadSettings *MemoryStreamConfig
}

// ToMemoryStreamConfig converts a StreamConfig to MemoryStreamConfig. It returns a default non-nil MemoryStreamConfig for nil input.
func ToMemoryStreamConfig(s *StreamConfig) (*MemoryStreamConfig, error) {
	ets, err := s.GetEffectiveTransportSettings()
	if err != nil {
		return nil, err
	}

	mss := &MemoryStreamConfig{
		ProtocolName:     s.GetEffectiveProtocol(),
		ProtocolSettings: ets,
	}

	if s != nil {
		if s.Address != nil {
			mss.Destination = &net.Destination{
				Address: s.Address.AsAddress(),
				Port:    net.Port(s.Port),
				Network: net.Network_TCP,
			}
		}
		mss.SocketSettings = CloneSocketConfig(s.SocketSettings)
	}

	if s != nil && s.HasSecuritySettings() {
		ess, err := s.GetEffectiveSecuritySettings()
		if err != nil {
			return nil, err
		}
		mss.SecurityType = s.SecurityType
		mss.SecuritySettings = ess
	}
	if s != nil && (len(s.Tcpmasks) != 0 || len(s.Udpmasks) != 0) {
		var tcpMasks []finalmask.TCPMask
		var udpMasks []finalmask.UDPMask

		for i := range s.Tcpmasks {
			mask, ok := s.Tcpmasks[i].(finalmask.TCPMask)
			if !ok {
				return nil, errors.New("not a TCPMask")
			}
			tcpMasks = append(tcpMasks, mask)
		}
		for i := range s.Udpmasks {
			mask, ok := s.Udpmasks[i].(finalmask.UDPMask)
			if !ok {
				return nil, errors.New("not a UDPMask")
			}
			udpMasks = append(udpMasks, mask)
		}

		dialTCP := func(ctx context.Context, dest net.Destination) (net.Conn, error) {
			return DialSystem(ctx, dest, mss.SocketSettings)
		}
		listen := func(ctx context.Context, addr net.Addr) (net.Listener, error) {
			return ListenSystem(ctx, addr, mss.SocketSettings)
		}
		dialUDP := func(ctx context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {
			conn, err := DialSystem(ctx, dest, mss.SocketSettings)
			if err != nil {
				return nil, nil, err
			}
			var newConn net.PacketConn
			var udpAddr net.Addr
			switch c := conn.(type) {
			case *net.PacketConnWrapper:
				newConn = c.PacketConn
				udpAddr = conn.RemoteAddr()
			case *cnc.Connection:
				newConn = &FakePacketConn{Conn: c}
				udpAddr = &net.UDPAddr{IP: []byte{0, 0, 0, 0}, Port: 0}
			default:
				panic(reflect.TypeOf(c))
			}
			return newConn, udpAddr, nil
		}
		listenPacket := func(ctx context.Context, addr net.Addr) (net.PacketConn, error) {
			return ListenSystemPacket(ctx, addr, mss.SocketSettings)
		}
		mss.FinalMask = finalmask.NewFinalMask(tcpMasks, udpMasks, dialTCP, listen, dialUDP, listenPacket)
	}

	if s != nil && s.QuicParams != nil {
		mss.QuicParams = s.QuicParams
	}

	return mss, nil
}
