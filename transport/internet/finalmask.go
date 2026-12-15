package internet

import (
	"context"
	"fmt"
	"slices"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

// PacketConnFromConn unwraps a UDP net.Conn returned by DialUDP or DialSystem into a PacketConn and remote address.
func PacketConnFromConn(conn net.Conn) (net.PacketConn, net.Addr) {
	switch c := conn.(type) {
	case *net.PacketConnWrapper:
		return c.PacketConn, c.RemoteAddr()
	case *cnc.Connection:
		return &FakePacketConn{Conn: c}, &net.UDPAddr{IP: []byte{0, 0, 0, 0}, Port: 0}
	case *net.UDPConn:
		if addr, ok := c.RemoteAddr().(*net.UDPAddr); ok && addr != nil {
			return &FakePacketConn{Conn: c}, addr
		}
		return c, &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
	default:
		if addr, ok := conn.RemoteAddr().(*net.UDPAddr); ok && addr != nil {
			return &FakePacketConn{Conn: conn}, addr
		}
		return &FakePacketConn{Conn: conn}, &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
	}
}

// FinalMask wraps system dial and listen operations with optional TCP/UDP mask chains.
// A zero-value FinalMask dials and listens directly via system dialer/listener.
type FinalMask struct {
	SocketSettings *SocketConfig

	tcpMasks []finalmask.TCPMask
	udpMasks []finalmask.UDPMask
}

func NewFinalMask(tcpMasks []finalmask.TCPMask, udpMasks []finalmask.UDPMask, sockopt *SocketConfig) FinalMask {
	tcpCopy := slices.Clone(tcpMasks)
	udpCopy := slices.Clone(udpMasks)
	slices.Reverse(tcpCopy)
	slices.Reverse(udpCopy)
	return FinalMask{
		SocketSettings: sockopt,
		tcpMasks:       tcpCopy,
		udpMasks:       udpCopy,
	}
}

func (fm FinalMask) HasMasks() bool {
	return len(fm.tcpMasks) > 0 || len(fm.udpMasks) > 0
}

func (fm FinalMask) dialBaseTCP(ctx context.Context, dest net.Destination) (net.Conn, error) {
	return DialSystem(ctx, dest, fm.SocketSettings)
}

func (fm FinalMask) dialBaseUDPPacket(ctx context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {
	conn, err := DialSystem(ctx, dest, fm.SocketSettings)
	if err != nil {
		return nil, nil, err
	}
	pktConn, addr := PacketConnFromConn(conn)
	return pktConn, addr, nil
}

func (fm FinalMask) DialTCP(ctx context.Context, dest net.Destination) (net.Conn, error) {
	if len(fm.tcpMasks) == 0 {
		return fm.dialBaseTCP(ctx, dest)
	}
	for i := range fm.tcpMasks {
		if i > 0 {
			if _, ok := fm.tcpMasks[i].(interface{ HandleDial() }); ok {
				return nil, fmt.Errorf("incorrect index: %d %T", i, fm.tcpMasks[i])
			}
		}
	}
	var conn net.Conn
	var err error
	if _, ok := fm.tcpMasks[0].(interface{ HandleDial() }); !ok {
		conn, err = fm.dialBaseTCP(ctx, dest)
		if err != nil {
			return nil, err
		}
	}
	dialer := &finalmask.Dialer{
		DialTCP: fm.dialBaseTCP,
		DialUDP: fm.dialBaseUDPPacket,
	}
	if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Source.IsValid() {
		dialer.Source = inbound.Source.RawNetAddr()
	}
	for i := range fm.tcpMasks {
		var newConn net.Conn
		newConn, err = fm.tcpMasks[i].WrapConnClient(ctx, conn, &dest, dialer)
		if err != nil {
			common.CloseIfExists(conn)
			return nil, err
		}
		conn = newConn
	}
	return conn, nil
}

func (fm FinalMask) ListenTCP(ctx context.Context, addr net.Addr) (net.Listener, error) {
	listener, err := ListenSystemTCP(ctx, addr, fm.SocketSettings)
	if err != nil {
		return nil, err
	}
	return fm.WrapTCPListener(ctx, listener)
}

// WrapTCPListener applies the configured TCP masks to an already-opened net.Listener.
func (fm FinalMask) WrapTCPListener(ctx context.Context, listener net.Listener) (net.Listener, error) {
	if len(fm.tcpMasks) == 0 {
		return listener, nil
	}
	off := 0
	for i := range fm.tcpMasks {
		if _, ok := fm.tcpMasks[i].(interface {
			Listen(net.Listener) (net.Listener, error)
		}); ok {
			if i-off == 0 {
				l, err := fm.tcpMasks[i].(interface {
					Listen(net.Listener) (net.Listener, error)
				}).Listen(listener)
				if err != nil {
					listener.Close()
					return nil, err
				}
				listener = l
			} else {
				l, err := fm.tcpMasks[i].(interface {
					Listen(net.Listener) (net.Listener, error)
				}).Listen(&finalMaskTCPListener{Listener: listener, ctx: ctx, tcpMasks: fm.tcpMasks[off:i]})
				if err != nil {
					listener.Close()
					return nil, err
				}
				listener = l
			}
			off = i + 1
		}
	}
	if off < len(fm.tcpMasks) {
		return &finalMaskTCPListener{Listener: listener, ctx: ctx, tcpMasks: fm.tcpMasks[off:]}, nil
	}
	return listener, nil
}

func (fm FinalMask) DialUDP(ctx context.Context, dest net.Destination) (net.Conn, error) {
	if len(fm.udpMasks) == 0 {
		return DialSystem(ctx, dest, fm.SocketSettings)
	}
	for i := range fm.udpMasks {
		if i > 0 {
			if _, ok := fm.udpMasks[i].(interface{ HandleDial() }); ok {
				return nil, fmt.Errorf("incorrect index: %d %T", i, fm.udpMasks[i])
			}
		}
	}
	var conn net.PacketConn
	var addr net.Addr
	var err error
	if _, ok := fm.udpMasks[0].(interface{ HandleDial() }); !ok {
		conn, addr, err = fm.dialBaseUDPPacket(ctx, dest)
		if err != nil {
			return nil, err
		}
	}
	dialer := &finalmask.Dialer{
		DialTCP: fm.dialBaseTCP,
		DialUDP: fm.dialBaseUDPPacket,
	}
	var sizes []int
	var conns []net.PacketConn
	for i := range fm.udpMasks {
		var newConn net.PacketConn
		if _, ok := fm.udpMasks[i].(interface{ HeaderConn() }); ok {
			newConn, err = fm.udpMasks[i].WrapPacketConnClient(ctx, nil, nil, nil)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			sizes = append(sizes, newConn.(interface{ Size() int }).Size())
			conns = append(conns, newConn)
		} else {
			if len(conns) > 0 {
				conn = &headerManagerConn{PacketConn: conn, ctx: ctx, sizes: sizes, conns: conns}
				sizes = nil
				conns = nil
			}
			newConn, err = fm.udpMasks[i].WrapPacketConnClient(ctx, conn, &dest, dialer)
			if err != nil {
				common.CloseIfExists(conn)
				return nil, err
			}
			conn = newConn
		}
	}
	if len(conns) > 0 {
		conn = &headerManagerConn{PacketConn: conn, ctx: ctx, sizes: sizes, conns: conns}
		sizes = nil
		conns = nil
	}
	if addr == nil {
		addr = &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
	}
	return &net.PacketConnWrapper{PacketConn: conn, Dest: addr}, nil
}

func (fm FinalMask) ListenUDP(ctx context.Context, addr net.Addr) (net.PacketConn, error) {
	if len(fm.udpMasks) == 0 {
		return ListenSystemUDP(ctx, addr, fm.SocketSettings)
	}
	for i := range fm.udpMasks {
		if i > 0 {
			if _, ok := fm.udpMasks[i].(interface{ HandleListen() }); ok {
				return nil, fmt.Errorf("incorrect index: %d %T", i, fm.udpMasks[i])
			}
		}
	}
	var conn net.PacketConn
	var err error
	if _, ok := fm.udpMasks[0].(interface{ HandleListen() }); !ok {
		conn, err = ListenSystemUDP(ctx, addr, fm.SocketSettings)
		if err != nil {
			return nil, err
		}
	}
	return fm.WrapUDPPacketConn(ctx, conn, addr)
}

// WrapUDPPacketConn applies the configured UDP masks to an already-opened net.PacketConn.
func (fm FinalMask) WrapUDPPacketConn(ctx context.Context, conn net.PacketConn, addr net.Addr) (net.PacketConn, error) {
	if len(fm.udpMasks) == 0 {
		return conn, nil
	}
	lc := &finalmask.ListenConfig{
		Listen:       func(addr net.Addr) (net.Listener, error) { return ListenSystemTCP(ctx, addr, fm.SocketSettings) },
		ListenPacket: func(addr net.Addr) (net.PacketConn, error) { return ListenSystemUDP(ctx, addr, fm.SocketSettings) },
	}
	var sizes []int
	var conns []net.PacketConn
	for i := range fm.udpMasks {
		var newConn net.PacketConn
		var err error
		if _, ok := fm.udpMasks[i].(interface{ HeaderConn() }); ok {
			newConn, err = fm.udpMasks[i].WrapPacketConnServer(ctx, nil, nil, nil)
			if err != nil {
				common.CloseIfExists(conn)
				return nil, err
			}
			sizes = append(sizes, newConn.(interface{ Size() int }).Size())
			conns = append(conns, newConn)
		} else {
			if len(conns) > 0 {
				conn = &headerManagerConn{PacketConn: conn, ctx: ctx, sizes: sizes, conns: conns}
				sizes = nil
				conns = nil
			}
			newConn, err = fm.udpMasks[i].WrapPacketConnServer(ctx, conn, addr, lc)
			if err != nil {
				common.CloseIfExists(conn)
				return nil, err
			}
			conn = newConn
		}
	}
	if len(conns) > 0 {
		conn = &headerManagerConn{PacketConn: conn, ctx: ctx, sizes: sizes, conns: conns}
		sizes = nil
		conns = nil
	}
	return conn, nil
}

type headerManagerConn struct {
	net.PacketConn
	ctx context.Context

	sizes []int
	conns []net.PacketConn
}

func (c *headerManagerConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	b := p
	if len(b) < finalmask.UDPSize {
		buf := buf.New()
		buf.Resize(0, finalmask.UDPSize)
		b = buf.Bytes()
		defer buf.Release()
	}

	for {
		n, addr, err = c.PacketConn.ReadFrom(b)
		if err != nil {
			return n, addr, err
		}
		buf := b[:n]

		sum := 0
		for _, size := range c.sizes {
			sum += size
		}

		if n < sum {
			errors.LogError(c.ctx, "[mask] drop packet from ", addr, " with size ", n)
			continue
		}

		for i := range c.conns {
			n, _, err = c.conns[i].ReadFrom(buf)
			if err != nil {
				errors.LogErrorInner(c.ctx, err, "[mask] drop packet from ", addr, " with size ", n)
				break
			}
			buf = buf[c.sizes[i] : n+c.sizes[i]]
		}

		if err != nil {
			continue
		}

		return copy(p, buf), addr, nil
	}
}

func (c *headerManagerConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	buf := buf.New()
	buf.Resize(0, finalmask.UDPSize)
	b := buf.Bytes()
	defer buf.Release()

	sum := 0
	for _, size := range c.sizes {
		sum += size
	}

	if sum+len(p) > finalmask.UDPSize {
		errors.LogError(c.ctx, "[mask] drop packet to ", addr, " with size ", len(p))
		return 0, nil
	}

	n = copy(b[sum:], p)

	for i := len(c.conns) - 1; i >= 0; i-- {
		n, err = c.conns[i].WriteTo(b[sum-c.sizes[i]:n+sum], nil)
		if err != nil {
			errors.LogErrorInner(c.ctx, err, "[mask] drop packet to ", addr, " with size ", len(p))
			return 0, nil
		}
		sum -= c.sizes[i]
	}

	if n > finalmask.UDPSize {
		errors.LogError(c.ctx, "[mask] drop packet to ", addr, " with size ", len(p))
		return 0, nil
	}

	_, err = c.PacketConn.WriteTo(b[:n], addr)
	if err != nil {
		return 0, err
	}

	return len(p), nil
}

type finalMaskTCPListener struct {
	net.Listener
	ctx      context.Context
	tcpMasks []finalmask.TCPMask
}

func (l *finalMaskTCPListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return conn, err
	}

	for i := range l.tcpMasks {
		var newConn net.Conn
		newConn, err = l.tcpMasks[i].WrapConnServer(l.ctx, conn)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = newConn
	}
	return conn, nil
}
