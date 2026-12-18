package internet

import (
	"context"
	go_errors "errors"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

var (
	Controllers           []func(network, address string, c syscall.RawConn) error
	ControllersLock       sync.Mutex
	effectiveSystemDialer SystemDialer = &DefaultSystemDialer{}
)

type SystemDialer interface {
	Dial(ctx context.Context, source net.Address, destination net.Destination, sockopt *SocketConfig) (net.Conn, error)
	DestIpAddress() net.IP
}

type DefaultSystemDialer struct {
	dns dns.Client
	obm outbound.Manager
}

func resolveSrcAddr(network net.Network, src net.Address) net.Addr {
	if src == nil || src == net.AnyIP {
		return nil
	}

	if network == net.Network_TCP {
		return &net.TCPAddr{
			IP:   src.IP(),
			Port: 0,
		}
	}

	return &net.UDPAddr{
		IP:   src.IP(),
		Port: 0,
	}
}

func (d *DefaultSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	errors.LogDebug(ctx, "dialing to "+dest.String())

	if dest.Network == net.Network_UDP {
		return d.dialUDP(ctx, src, dest, sockopt, "udp", 0, false)
	}
	// Chrome defaults
	keepAliveConfig := net.KeepAliveConfig{
		Enable:   true,
		Idle:     45 * time.Second,
		Interval: 45 * time.Second,
		Count:    -1,
	}
	keepAlive := time.Duration(0)
	if sockopt != nil {
		if sockopt.TcpKeepAliveIdle*sockopt.TcpKeepAliveInterval < 0 {
			return nil, errors.New("invalid TcpKeepAliveIdle or TcpKeepAliveInterval value: ", sockopt.TcpKeepAliveIdle, " ", sockopt.TcpKeepAliveInterval)
		}
		if sockopt.TcpKeepAliveIdle < 0 || sockopt.TcpKeepAliveInterval < 0 {
			keepAlive = -1
			keepAliveConfig.Enable = false
		}
		if sockopt.TcpKeepAliveIdle > 0 {
			keepAliveConfig.Idle = time.Duration(sockopt.TcpKeepAliveIdle) * time.Second
		}
		if sockopt.TcpKeepAliveInterval > 0 {
			keepAliveConfig.Interval = time.Duration(sockopt.TcpKeepAliveInterval) * time.Second
		}
	}
	dialer := &net.Dialer{
		Timeout:         time.Second * 16,
		LocalAddr:       resolveSrcAddr(dest.Network, src),
		KeepAlive:       keepAlive,
		KeepAliveConfig: keepAliveConfig,
	}

	if sockopt != nil || len(Controllers) > 0 {
		if sockopt != nil && sockopt.TcpMptcp {
			dialer.SetMultipathTCP(true)
		}
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			for _, ctl := range Controllers {
				if err := ctl(network, address, c); err != nil {
					return errors.New("failed to apply external controller").Base(err)
				}
			}
			if sockopt != nil {
				var sockErr, controlErr error
				controlErr = c.Control(func(fd uintptr) {
					if sockErr = applyOutboundSocketOptions(network, address, fd, sockopt); sockErr != nil {
						errors.LogInfoInner(ctx, sockErr, "failed to apply socket options")
					}
				})
				if _, ok := sockErr.(*BindError); ok {
					return sockErr
				}
				return controlErr
			}
			return nil
		}
	}

	return dialer.DialContext(ctx, dest.Network.SystemString(), dest.NetAddr())
}

func (d *DefaultSystemDialer) DialUDPFrom(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig, network string, localPort uint16) (net.Conn, error) {
	errors.LogDebug(ctx, "dialing to "+dest.String())
	return d.dialUDP(ctx, src, dest, sockopt, network, localPort, network == "udp")
}

func (d *DefaultSystemDialer) dialUDP(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig, network string, localPort uint16, dualStack bool) (net.Conn, error) {
	destAddr, err := net.ResolveUDPAddr("udp", dest.NetAddr())
	if err != nil {
		return nil, err
	}
	var srcAddr *net.UDPAddr
	if src != nil && src != net.AnyIP {
		srcAddr = &net.UDPAddr{IP: src.IP(), Port: int(localPort)}
	}
	if network == "udp4" || network == "udp6" {
		wantIPv4 := network == "udp4"
		if srcAddr != nil {
			isIPv4 := srcAddr.IP.To4() != nil
			if wantIPv4 != isIPv4 {
				return nil, errors.New("source address is not compatible with ", network)
			}
		} else {
			wildcard := net.AnyIPv6.IP()
			if wantIPv4 {
				wildcard = net.AnyIP.IP()
			}
			srcAddr = &net.UDPAddr{IP: wildcard, Port: int(localPort)}
		}
	} else if srcAddr == nil {
		if dualStack {
			srcAddr = &net.UDPAddr{Port: int(localPort)}
		} else {
			wildcard := net.AnyIP.IP()
			if destAddr.IP.To4() == nil {
				wildcard = net.AnyIPv6.IP()
			}
			srcAddr = &net.UDPAddr{IP: wildcard, Port: int(localPort)}
		}
	}
	var lc net.ListenConfig
	if sockopt != nil || len(Controllers) > 0 {
		lc.Control = func(network, _ string, c syscall.RawConn) error {
			for _, ctl := range Controllers {
				if err := ctl(network, destAddr.String(), c); err != nil {
					return errors.New("failed to apply external controller").Base(err)
				}
			}
			if sockopt != nil {
				var sockErr, controlErr error
				controlErr = c.Control(func(fd uintptr) {
					if sockErr = applyOutboundSocketOptions(network, destAddr.String(), fd, sockopt); sockErr != nil {
						errors.LogInfoInner(ctx, sockErr, "failed to apply socket options")
					}
				})
				if _, ok := sockErr.(*BindError); ok {
					return sockErr
				}
				return controlErr
			}
			return nil
		}
	}
	packetConn, err := lc.ListenPacket(ctx, network, srcAddr.String())
	var bindErr *BindError
	if err != nil && runtime.GOOS == "windows" && go_errors.As(err, &bindErr) {
		// Keep dual-stack UDP when possible. If the interface cannot bind both
		// families, retry a socket that cannot send on the unbound family.
		fallback := network
		if fallback == "udp" {
			fallback = "udp6"
			if destAddr.IP.To4() != nil {
				fallback = "udp4"
			}
		}
		packetConn, err = lc.ListenPacket(ctx, fallback, srcAddr.String())
	}
	if err == nil && runtime.GOOS == "darwin" {
		packetConn, err = avoidDarwinTunUDPPort(ctx, packetConn, func() (net.PacketConn, error) {
			return lc.ListenPacket(ctx, network, srcAddr.String())
		})
	}
	if err != nil {
		return nil, err
	}
	return &net.PacketConnWrapper{
		PacketConn: packetConn,
		Dest:       destAddr,
	}, nil
}

func (d *DefaultSystemDialer) DestIpAddress() net.IP {
	return nil
}

// avoidDarwinTunUDPPort rebinds once if a wildcard outbound UDP socket on
// Darwin landed on the TUN flow's own source port. Keeping the first socket
// open during the retry forces the kernel to pick a different port so late
// utun replies cannot loop back into this socket after the local app closes.
func avoidDarwinTunUDPPort(ctx context.Context, packetConn net.PacketConn, rebind func() (net.PacketConn, error)) (net.PacketConn, error) {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.Name != "tun" || inbound.Source.Network != net.Network_UDP || inbound.Source.Port == 0 {
		return packetConn, nil
	}
	addr, ok := packetConn.LocalAddr().(*net.UDPAddr)
	if !ok || !addr.IP.IsUnspecified() || addr.Port != int(inbound.Source.Port) {
		return packetConn, nil
	}
	next, err := rebind()
	packetConn.Close()
	return next, err
}

type SystemDialerAdapter interface {
	Dial(network string, address string) (net.Conn, error)
}

type SimpleSystemDialer struct {
	adapter SystemDialerAdapter
}

func WithAdapter(dialer SystemDialerAdapter) SystemDialer {
	return &SimpleSystemDialer{
		adapter: dialer,
	}
}

func (v *SimpleSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	return v.adapter.Dial(dest.Network.SystemString(), dest.NetAddr())
}

func (d *SimpleSystemDialer) DestIpAddress() net.IP {
	return nil
}

// UseAlternativeSystemDialer replaces the current system dialer with a given one.
// Caller must ensure there is no race condition.
//
// xray:api:stable
func UseAlternativeSystemDialer(dialer SystemDialer) {
	if dialer == nil {
		dialer = &DefaultSystemDialer{}
	}
	effectiveSystemDialer = dialer
}

// RegisterDialerController adds a controller to the effective system dialer.
// The controller can be used to operate on file descriptors before they are put into use.
// It receives the network and resolved remote address, as in net.Dialer.Control.
// It only works when effective dialer is the default dialer.
//
// xray:api:beta
func RegisterDialerController(ctl func(network, address string, c syscall.RawConn) error) error {
	if ctl == nil {
		return errors.New("nil listener controller")
	}

	ControllersLock.Lock()
	Controllers = append(Controllers, ctl)
	ControllersLock.Unlock()

	_, ok := effectiveSystemDialer.(*DefaultSystemDialer)
	if !ok {
		return errors.New("RegisterListenerController not supported in custom dialer")
	}

	return nil
}

type FakePacketConn struct {
	net.Conn
}

func (c *FakePacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, err = c.Read(p)
	switch a := c.Conn.RemoteAddr().(type) {
	case *net.UDPAddr:
		if a != nil {
			return n, a, err
		}
	case *net.TCPAddr:
		if a != nil {
			return n, &net.UDPAddr{IP: a.IP, Port: a.Port}, err
		}
	}
	return n, &net.UDPAddr{IP: []byte{0, 0, 0, 0}}, err
}

func (c *FakePacketConn) WriteTo(p []byte, _ net.Addr) (n int, err error) {
	return c.Write(p)
}

func (c *FakePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
}
