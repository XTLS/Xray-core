package socks

import (
	"context"
	"io"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Client is a Socks5 client.
type Client struct {
	server        *protocol.ServerSpec
	policyManager policy.Manager
}

// NewClient create a new Socks5 client based on the given config.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config.Server == nil {
		return nil, errors.New(`no target server found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	v := core.MustFromContext(ctx)
	c := &Client{
		server:        server,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
	}

	return c, nil
}

// DialNative opens the SOCKS connection and transfers ownership to the caller.
func (c *Client) DialNative(ctx context.Context, dialer internet.Dialer) (net.Conn, error) {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return nil, errors.New("target not specified.")
	}
	ob := outbounds[len(outbounds)-1]
	switch ob.Target.Network {
	case net.Network_TCP, net.Network_UDP:
	default:
		return nil, routing.ErrNativeDialUnsupported
	}
	conn, request, udpRequest, p, err := c.open(ctx, dialer, ob)
	if err != nil {
		return nil, err
	}
	if udpRequest == nil {
		return proxy.WithOutboundPolicy(conn, p.Timeouts), nil
	}

	packet, codec, err := openUDP(ctx, dialer, request, udpRequest)
	if err != nil {
		conn.Close()
		return nil, err
	}
	association := proxy.NewOutboundDatagram(&udpAssociation{Conn: packet, control: conn}, codec, p.Timeouts)
	go func() {
		// SOCKS keeps the UDP association open for the life of the control connection.
		_, _ = io.Copy(io.Discard, conn)
		_ = association.Close()
	}()
	return association, nil
}

type udpAssociation struct {
	net.Conn
	control net.Conn
}

func (c *udpAssociation) Close() error {
	return common.ChainedClosable{c.Conn, c.control}.Close()
}

func openUDP(ctx context.Context, dialer internet.Dialer, request, relay *protocol.RequestHeader) (net.Conn, *transport.Link, error) {
	conn, err := dialer.Dial(ctx, relay.Destination())
	if err != nil {
		return nil, nil, errors.New("failed to create UDP connection").Base(err)
	}
	return conn, &transport.Link{
		Reader: &UDPReader{Reader: conn},
		Writer: &UDPWriter{Writer: conn, Request: request},
	}, nil
}

func (c *Client) open(ctx context.Context, dialer internet.Dialer, ob *session.Outbound) (stat.Connection, *protocol.RequestHeader, *protocol.RequestHeader, policy.Session, error) {
	var p policy.Session
	destination := ob.Target
	if !destination.IsValid() {
		return nil, nil, nil, p, errors.New("target not specified.")
	}
	ob.Name = "socks"
	ob.CanSpliceCopy = 2

	dest := c.server.Destination
	var conn stat.Connection
	if err := retry.ExponentialBackoffContext(ctx, 5, 100).On(func() error {
		var err error
		conn, err = dialer.Dial(ctx, dest)
		return err
	}); err != nil {
		return nil, nil, nil, p, errors.New("failed to find an available destination").Base(err)
	}
	if conn == nil {
		return nil, nil, nil, p, ctx.Err()
	}

	request := &protocol.RequestHeader{
		Version: socks5Version,
		Command: protocol.RequestCommandTCP,
		Address: destination.Address,
		Port:    destination.Port,
		User:    c.server.User,
	}
	if destination.Network == net.Network_UDP {
		request.Command = protocol.RequestCommandUDP
	}
	var level uint32
	if request.User != nil {
		level = request.User.Level
	}
	p = c.policyManager.ForLevel(level)

	stop := context.AfterFunc(ctx, func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(p.Timeouts.Handshake)); err != nil {
		errors.LogInfoInner(ctx, err, "failed to set deadline for handshake")
	}
	udpRequest, err := ClientHandshake(request, conn, conn)
	if !stop() {
		return nil, nil, nil, p, ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, nil, nil, p, errors.New("failed to establish connection to server").Base(err)
	}
	if udpRequest != nil && (udpRequest.Address == net.AnyIP || udpRequest.Address == net.AnyIPv6) {
		udpRequest.Address = dest.Address
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		errors.LogInfoInner(ctx, err, "failed to clear deadline after handshake")
	}
	return conn, request, udpRequest, p, nil
}

// Process implements proxy.Outbound.Process.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	conn, request, udpRequest, p, err := c.open(ctx, dialer, ob)
	if err != nil {
		return err
	}
	defer func() {
		if err := conn.Close(); err != nil {
			errors.LogInfoInner(ctx, err, "failed to closed connection")
		}
	}()

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}

	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, p.Timeouts.ConnectionIdle)

	var requestFunc func() error
	var responseFunc func() error
	if request.Command == protocol.RequestCommandTCP {
		requestFunc = func() error {
			defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
			return buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer))
		}
		responseFunc = func() error {
			ob.CanSpliceCopy = 1
			defer timer.SetTimeout(p.Timeouts.UplinkOnly)
			return buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer))
		}
	} else if request.Command == protocol.RequestCommandUDP {
		udpConn, codec, err := openUDP(ctx, dialer, request, udpRequest)
		if err != nil {
			return err
		}
		defer udpConn.Close()
		requestFunc = func() error {
			defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
			return buf.Copy(link.Reader, codec.Writer, buf.UpdateActivity(timer))
		}
		responseFunc = func() error {
			ob.CanSpliceCopy = 1
			defer timer.SetTimeout(p.Timeouts.UplinkOnly)
			return buf.Copy(codec.Reader, link.Writer, buf.UpdateActivity(timer))
		}
	}

	if newCtx != nil {
		ctx = newCtx
	}

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
