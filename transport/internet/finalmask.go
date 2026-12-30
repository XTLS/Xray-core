package internet

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
)

const (
	UDPSize = 4096
)

type MaskDialer struct {
	OwnerCtx context.Context
	Source   net.Addr
	DialTCP  func(context.Context, net.Destination) (net.Conn, error)
	DialUDP  func(context.Context, net.Destination) (net.PacketConn, net.Addr, error)
}

func (d *MaskDialer) Owner() context.Context {
	if d == nil {
		return nil
	}
	return d.OwnerCtx
}

type TCPMask interface {
	WrapConnClient(context.Context, net.Conn, *net.Destination, *MaskDialer) (net.Conn, error)
	WrapConnServer(context.Context, net.Conn) (net.Conn, error)
}

type UDPMask interface {
	WrapPacketConnClient(context.Context, net.PacketConn, *net.Destination, *MaskDialer) (net.PacketConn, error)
	WrapPacketConnServer(context.Context, net.PacketConn) (net.PacketConn, error)
}

type TcpMaskConn interface {
	RawConn() net.Conn
	Splice() bool
}

func UnwrapTcpMask(conn net.Conn) net.Conn {
	for {
		if v, ok := conn.(TcpMaskConn); ok {
			if !v.Splice() {
				return conn
			}
			conn = v.RawConn()
		} else {
			return conn
		}
	}
}

func newZeroUDPAddr() *net.UDPAddr {
	return &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
}

// PacketConnFromConn unwraps a UDP net.Conn returned by DialUDP or DialSystem into a PacketConn and remote address.
func PacketConnFromConn(conn net.Conn) (net.PacketConn, net.Addr) {
	switch c := conn.(type) {
	case *net.PacketConnWrapper:
		return c.PacketConn, c.RemoteAddr()
	case *cnc.Connection:
		return &FakePacketConn{Conn: c}, newZeroUDPAddr()
	case *net.UDPConn:
		if addr, ok := c.RemoteAddr().(*net.UDPAddr); ok && addr != nil {
			return &FakePacketConn{Conn: c}, addr
		}
		return c, newZeroUDPAddr()
	default:
		if addr, ok := conn.RemoteAddr().(*net.UDPAddr); ok && addr != nil {
			return &FakePacketConn{Conn: conn}, addr
		}
		return &FakePacketConn{Conn: conn}, newZeroUDPAddr()
	}
}

// FinalMask wraps system dial and listen operations with optional TCP/UDP mask chains.
// A zero-value FinalMask dials and listens directly via system dialer/listener.
type FinalMask struct {
	SocketSettings *SocketConfig
	OwnerCtx       context.Context

	tcpMasks []TCPMask
	udpMasks []UDPMask
}

func NewFinalMask(tcpMasks []TCPMask, udpMasks []UDPMask, sockopt *SocketConfig) FinalMask {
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

func (fm FinalMask) dialBaseUDPPacket(ctx context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {
	conn, err := DialSystem(ctx, dest, fm.SocketSettings)
	if err != nil {
		return nil, nil, err
	}
	pktConn, addr := PacketConnFromConn(conn)
	return pktConn, addr, nil
}

func (fm FinalMask) maskDialer() *MaskDialer {
	return &MaskDialer{
		OwnerCtx: fm.OwnerCtx,
		DialTCP: func(ctx context.Context, dest net.Destination) (net.Conn, error) {
			return DialSystem(ctx, dest, fm.SocketSettings)
		},
		DialUDP: fm.dialBaseUDPPacket,
	}
}

func (fm FinalMask) DialTCP(ctx context.Context, dest net.Destination) (net.Conn, error) {
	conn, err := DialSystem(ctx, dest, fm.SocketSettings)
	if err != nil || len(fm.tcpMasks) == 0 {
		return conn, err
	}
	dialer := fm.maskDialer()
	if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Source.IsValid() {
		dialer.Source = inbound.Source.RawNetAddr()
	}
	for _, mask := range fm.tcpMasks {
		wrapped, err := mask.WrapConnClient(ctx, conn, &dest, dialer)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = wrapped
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
	for i, mask := range fm.tcpMasks {
		wrapper, ok := mask.(interface {
			Listen(net.Listener) (net.Listener, error)
		})
		if !ok {
			continue
		}
		base := listener
		if i > off {
			base = &finalMaskTCPListener{Listener: listener, ctx: ctx, tcpMasks: fm.tcpMasks[off:i]}
		}
		wrapped, err := wrapper.Listen(base)
		if err != nil {
			_ = listener.Close()
			return nil, err
		}
		listener = wrapped
		off = i + 1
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
	for i := 1; i < len(fm.udpMasks); i++ {
		if _, ok := fm.udpMasks[i].(interface{ HandleDial() }); ok {
			return nil, fmt.Errorf("incorrect index: %d %T", i, fm.udpMasks[i])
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
	dialer := fm.maskDialer()
	conn, err = wrapUDPMasks(ctx, conn, fm.udpMasks, func(mask UDPMask, c net.PacketConn) (net.PacketConn, error) {
		if c == nil && isUDPHeaderMask(mask) {
			return mask.WrapPacketConnClient(ctx, nil, nil, nil)
		}
		return mask.WrapPacketConnClient(ctx, c, &dest, dialer)
	})
	if err != nil {
		return nil, err
	}
	if addr == nil {
		addr = newZeroUDPAddr()
	}
	return &net.PacketConnWrapper{PacketConn: conn, Dest: addr}, nil
}

func (fm FinalMask) ListenUDP(ctx context.Context, addr net.Addr) (net.PacketConn, error) {
	if len(fm.udpMasks) == 0 {
		return ListenSystemUDP(ctx, addr, fm.SocketSettings)
	}
	for i := 1; i < len(fm.udpMasks); i++ {
		if _, ok := fm.udpMasks[i].(interface{ HandleListen() }); ok {
			return nil, fmt.Errorf("incorrect index: %d %T", i, fm.udpMasks[i])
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
	return fm.WrapUDPPacketConn(ctx, conn)
}

// WrapUDPPacketConn applies the configured UDP masks to an already-opened net.PacketConn.
func (fm FinalMask) WrapUDPPacketConn(ctx context.Context, conn net.PacketConn) (net.PacketConn, error) {
	if len(fm.udpMasks) == 0 {
		return conn, nil
	}
	return wrapUDPMasks(ctx, conn, fm.udpMasks, func(mask UDPMask, c net.PacketConn) (net.PacketConn, error) {
		return mask.WrapPacketConnServer(ctx, c)
	})
}

func isUDPHeaderMask(mask UDPMask) bool {
	_, ok := mask.(interface{ HeaderConn() })
	return ok
}

func wrapUDPMasks(
	ctx context.Context,
	conn net.PacketConn,
	masks []UDPMask,
	wrap func(UDPMask, net.PacketConn) (net.PacketConn, error),
) (net.PacketConn, error) {
	var sizes []int
	var conns []net.PacketConn
	flushHeaders := func() {
		if len(conns) > 0 {
			conn = newHeaderManagerConn(ctx, conn, sizes, conns)
			sizes = nil
			conns = nil
		}
	}

	for _, mask := range masks {
		if isUDPHeaderMask(mask) {
			hc, err := wrap(mask, nil)
			if err != nil {
				common.CloseIfExists(conn)
				return nil, err
			}
			sizes = append(sizes, hc.(interface{ Size() int }).Size())
			conns = append(conns, hc)
			continue
		}
		flushHeaders()
		next, err := wrap(mask, conn)
		if err != nil {
			common.CloseIfExists(conn)
			return nil, err
		}
		conn = next
	}
	flushHeaders()
	return conn, nil
}

var (
	errMaskPacketTooShort = errors.New("mask packet too short")
	errMaskPacketTooLarge = errors.New("mask packet too large")

	udpMaskBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, UDPSize)
			return &b
		},
	}
)

type headerManagerConn struct {
	net.PacketConn
	ctx        context.Context
	headerSize int
	sizes      []int
	conns      []net.PacketConn
}

func newBaseHeaderManagerConn(ctx context.Context, conn net.PacketConn, sizes []int, conns []net.PacketConn) *headerManagerConn {
	sum := 0
	for _, s := range sizes {
		sum += s
	}
	return &headerManagerConn{
		PacketConn: conn,
		ctx:        ctx,
		headerSize: sum,
		sizes:      sizes,
		conns:      conns,
	}
}

func (c *headerManagerConn) decodeInPlace(raw []byte) ([]byte, error) {
	if len(raw) < c.headerSize {
		return nil, errMaskPacketTooShort
	}
	payload := raw
	for i, hc := range c.conns {
		n, _, err := hc.ReadFrom(payload)
		if err != nil {
			return nil, err
		}
		if n < 0 || c.sizes[i]+n > len(payload) {
			return nil, errMaskPacketTooShort
		}
		payload = payload[c.sizes[i] : c.sizes[i]+n]
	}
	return payload, nil
}

// encodeInto masks plain into dst[0:n]. Caller must ensure len(dst) >= UDPSize
// (or sufficient capacity for trailer-appending masks such as aes128gcm).
func (c *headerManagerConn) encodeInto(dst, plain []byte) (int, error) {
	sum := c.headerSize
	if sum+len(plain) > UDPSize || sum+len(plain) > len(dst) {
		return 0, errMaskPacketTooLarge
	}
	n := copy(dst[sum:], plain)
	for i := len(c.conns) - 1; i >= 0; i-- {
		var err error
		n, err = c.conns[i].WriteTo(dst[sum-c.sizes[i]:sum+n], nil)
		if err != nil {
			return 0, err
		}
		sum -= c.sizes[i]
	}
	if n > UDPSize || n > len(dst) {
		return 0, errMaskPacketTooLarge
	}
	return n, nil
}

func (c *headerManagerConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	b := p
	var bp *[]byte
	if len(b) < UDPSize {
		bp = udpMaskBufPool.Get().(*[]byte)
		b = *bp
		defer udpMaskBufPool.Put(bp)
	}

	for {
		n, addr, err = c.PacketConn.ReadFrom(b)
		if err != nil {
			return n, addr, err
		}
		payload, decErr := c.decodeInPlace(b[:n])
		if decErr != nil {
			errors.LogErrorInner(c.ctx, decErr, "[mask] drop packet from ", addr, " with size ", n)
			continue
		}
		return copy(p, payload), addr, nil
	}
}

func (c *headerManagerConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	bp := udpMaskBufPool.Get().(*[]byte)
	b := *bp
	defer udpMaskBufPool.Put(bp)

	n, err = c.encodeInto(b, p)
	if err != nil {
		errors.LogErrorInner(c.ctx, err, "[mask] drop packet to ", addr, " with size ", len(p))
		return 0, nil
	}
	if _, err = c.PacketConn.WriteTo(b[:n], addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

type finalMaskTCPListener struct {
	net.Listener
	ctx      context.Context
	tcpMasks []TCPMask
}

func (l *finalMaskTCPListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return conn, err
	}
	for _, mask := range l.tcpMasks {
		newConn, err := mask.WrapConnServer(l.ctx, conn)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = newConn
	}
	return conn, nil
}
