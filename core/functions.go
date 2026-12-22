package core

import (
	"bytes"
	"context"
	"io"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/signal/done"
	xruntime "github.com/xtls/xray-core/core/runtime"
)

// StartInstance starts a new Xray instance with given serialized config.
// Supported formats include JSON, TOML, and YAML.
//
// xray:api:stable
func StartInstance(configFormat string, configBytes []byte) (*Instance, error) {
	if configFormat == "" {
		configFormat = "json"
	}
	config, err := LoadConfig(configFormat, bytes.NewReader(configBytes))
	if err != nil {
		return nil, err
	}
	instance, err := New(config)
	if err != nil {
		return nil, err
	}
	if err := instance.Start(); err != nil {
		return nil, err
	}
	return instance, nil
}

// Dial provides an easy way for upstream caller to create net.Conn through Xray.
// It dispatches the request to the given destination by the given Xray instance.
// Since it is under a proxy context, the LocalAddr() and RemoteAddr() in returned net.Conn
// will not show real addresses being used for communication.
//
// xray:api:stable
func Dial(ctx context.Context, v *Instance, dest net.Destination) (net.Conn, error) {
	ctx = xruntime.ContextWithInstance(ctx, v)

	dispatcher := v.Dispatcher
	if dispatcher == nil {
		return nil, errors.New("routing.Dispatcher is not registered in Xray core")
	}

	r, err := dispatcher.Dispatch(ctx, dest)
	if err != nil {
		return nil, err
	}
	var readerOpt cnc.ConnectionOption
	if dest.Network == net.Network_TCP {
		readerOpt = cnc.ConnectionOutputMulti(r.Reader)
	} else {
		readerOpt = cnc.ConnectionOutputMultiUDP(r.Reader)
	}
	return cnc.NewConnection(cnc.ConnectionInputMulti(r.Writer), readerOpt), nil
}

// DialUDP provides a way to exchange UDP packets through Xray instance to remote servers.
// Since it is under a proxy context, the LocalAddr() in returned PacketConn will not show the real address.
//
// TODO: SetDeadline() / SetReadDeadline() / SetWriteDeadline() are not implemented.
//
// xray:api:beta
func DialUDP(ctx context.Context, v *Instance) (net.PacketConn, error) {
	ctx = xruntime.ContextWithInstance(ctx, v)

	dispatcher := v.Dispatcher
	if dispatcher == nil {
		return nil, errors.New("routing.Dispatcher is not registered in Xray core")
	}
	return newUDPPacketConn(ctx, dispatcher), nil
}

type udpPacketConn struct {
	dispatcher *routing.UDPDispatcher
	cache      chan *udp.Packet
	done       *done.Instance
	ctx        context.Context
	stop       func() bool
}

func newUDPPacketConn(ctx context.Context, dispatcher routing.Dispatcher) net.PacketConn {
	c := &udpPacketConn{
		cache: make(chan *udp.Packet, 16),
		done:  done.New(),
		ctx:   ctx,
	}
	c.dispatcher = routing.NewUDPDispatcher(dispatcher, c.callback)
	c.stop = context.AfterFunc(ctx, func() { _ = c.Close() })
	return c
}

func (c *udpPacketConn) callback(_ context.Context, packet *udp.Packet) {
	select {
	case <-c.done.Wait():
		packet.Payload.Release()
	case c.cache <- packet:
	default:
		packet.Payload.Release()
	}
}

func (c *udpPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var packet *udp.Packet
	select {
	case <-c.done.Wait():
		select {
		case packet = <-c.cache:
		default:
			return 0, nil, io.EOF
		}
	case packet = <-c.cache:
	}
	defer packet.Payload.Release()
	return copy(p, packet.Payload.Bytes()), &net.UDPAddr{
		IP:   packet.Source.Address.IP(),
		Port: int(packet.Source.Port),
	}, nil
}

func (c *udpPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.done.Done() {
		return 0, io.ErrClosedPipe
	}
	buffer := buf.New()
	raw := buffer.Extend(buf.Size)
	n := copy(raw, p)
	buffer.Resize(0, int32(n))

	destination := net.DestinationFromAddr(addr)
	buffer.UDP = &destination
	if err := c.dispatcher.Dispatch(c.ctx, destination, buffer); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *udpPacketConn) Close() error {
	c.stop()
	err := c.done.Close()
	_ = c.dispatcher.Close()
	for {
		select {
		case packet := <-c.cache:
			packet.Payload.Release()
		default:
			return err
		}
	}
}

func (c *udpPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{
		IP:   []byte{0, 0, 0, 0},
		Port: 0,
	}
}

func (c *udpPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *udpPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *udpPacketConn) SetWriteDeadline(time.Time) error { return nil }
