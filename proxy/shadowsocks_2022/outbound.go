package shadowsocks_2022

import (
	"context"
	"crypto/rand"
	"io"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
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
)

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}

type Outbound struct {
	server        net.Destination
	method        *CipherMethod
	pskList       [][]byte
	finalPSK      []byte
	udpCodec      *UDPClientCodec
	policyManager policy.Manager
}

func NewClient(ctx context.Context, config *ClientConfig) (*Outbound, error) {
	method, err := GetCipherMethod(config.Method)
	if err != nil {
		return nil, errors.New("unsupported method: ", config.Method).Base(err)
	}

	pskList, err := ParsePSKList(config.Key, method.KeySaltLength)
	if err != nil {
		return nil, errors.New("invalid key: ", config.Key).Base(err)
	}

	if method.IsChaCha && len(pskList) > 1 {
		return nil, errors.New("multi-key is not supported for chacha20-poly1305")
	}

	finalPSK := pskList[len(pskList)-1]
	udpCodec, err := NewUDPClientCodec(method, pskList)
	if err != nil {
		return nil, errors.New("failed to create udp client codec").Base(err)
	}

	v := core.MustFromContext(ctx)
	return &Outbound{
		server: net.Destination{
			Address: config.Address.AsAddress(),
			Port:    net.Port(config.Port),
			Network: net.Network_TCP,
		},
		method:        method,
		pskList:       pskList,
		finalPSK:      finalPSK,
		udpCodec:      udpCodec,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
	}, nil
}

func (o *Outbound) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	return o.process(ctx, link, dialer, nil)
}

func (o *Outbound) DialNative(ctx context.Context, dialer internet.Dialer) (net.Conn, error) {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || session.TimeoutOnlyFromContext(ctx) {
		return nil, routing.ErrNativeDialUnsupported
	}
	switch outbounds[len(outbounds)-1].Target.Network {
	case net.Network_TCP, net.Network_UDP:
	default:
		return nil, routing.ErrNativeDialUnsupported
	}
	var conn net.Conn
	err := o.process(ctx, nil, dialer, &conn)
	return conn, err
}

func (o *Outbound) process(ctx context.Context, link *transport.Link, dialer internet.Dialer, opened *net.Conn) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	ob.Name = "shadowsocks-2022"
	ob.CanSpliceCopy = 3
	destination := ob.Target
	network := destination.Network

	errors.LogInfo(ctx, "tunneling request to ", destination, " via ", o.server.NetAddr())

	serverDestination := o.server
	serverDestination.Network = network

	var conn net.Conn
	retryCtx := context.Background()
	if opened != nil {
		retryCtx = ctx
	}
	if err := retry.ExponentialBackoffContext(retryCtx, 5, 100).On(func() error {
		rawConn, err := dialer.Dial(ctx, serverDestination)
		if err != nil {
			return err
		}
		conn = rawConn
		return nil
	}); err != nil {
		return errors.New("failed to find an available destination").Base(err)
	}
	defer func() {
		if opened == nil || *opened == nil {
			conn.Close()
		}
	}()
	var datagram transport.Link
	if network == net.Network_UDP {
		udpSession, err := o.udpCodec.NewClientSession()
		if err != nil {
			return errors.New("failed to create client udp session").Base(err)
		}
		datagram.Reader = &UDPReader{Reader: conn, Session: udpSession}
		datagram.Writer = &UDPWriter{Writer: conn, Destination: destination, Session: udpSession}
	}

	sessionPolicy := o.policyManager.ForLevel(0)
	if opened != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		if network == net.Network_UDP {
			*opened = proxy.NewOutboundDatagram(conn, &datagram, sessionPolicy.Timeouts)
			return nil
		}
		ctx = context.WithoutCancel(ctx)
	}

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
	}, sessionPolicy.Timeouts.ConnectionIdle)

	ctx = policy.ContextWithBufferPolicy(ctx, sessionPolicy.Buffer)

	if newCtx != nil {
		ctx = newCtx
	}

	if network == net.Network_TCP {
		var clientSalt [32]byte
		clientSaltSlice := clientSalt[:o.method.KeySaltLength]
		if _, err := io.ReadFull(rand.Reader, clientSaltSlice); err != nil {
			return errors.New("failed to generate client salt").Base(err)
		}

		writer := &tcpRequestWriter{start: func(payload []byte) (buf.Writer, error) {
			return WriteTCPRequest(conn, o.method, o.pskList, destination, clientSaltSlice, payload)
		}}
		openResponse := func() (buf.Reader, error) {
			return ReadTCPResponse(conn, o.method, o.finalPSK, clientSaltSlice)
		}
		if opened != nil {
			context.AfterFunc(ctx, func() { conn.Close() })
			codec, err := proxy.OpenCodecLink(ctx, cancel, writer, timer, openResponse)
			if err != nil {
				return err
			}
			*opened = proxy.NewOutboundStream(conn, codec, nil, timer, sessionPolicy.Timeouts,
				0, net.Network_TCP, func() error { return writer.WriteMultiBuffer(nil) })
			return nil
		}

		requestDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
			var initial buf.MultiBuffer
			if timeoutReader, ok := link.Reader.(buf.TimeoutReader); ok {
				mb, err := timeoutReader.ReadMultiBufferTimeout(0)
				if err == nil {
					initial = mb
				} else {
					buf.ReleaseMulti(mb)
				}
			}
			if err := writer.WriteMultiBuffer(initial); err != nil {
				return err
			}
			return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
		}

		responseDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
			responseReader, err := openResponse()
			if err != nil {
				return err
			}

			return buf.Copy(responseReader, link.Writer, buf.UpdateActivity(timer))
		}

		responseDonePost := task.OnSuccess(responseDone, task.Close(link.Writer))
		if err := task.Run(ctx, requestDone, responseDonePost); err != nil {
			return errors.New("connection ends").Base(err)
		}

		return nil
	}

	if network == net.Network_UDP {
		requestDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
			if err := buf.Copy(link.Reader, datagram.Writer, buf.UpdateActivity(timer)); err != nil {
				return errors.New("failed to transport all UDP request").Base(err)
			}
			return nil
		}

		responseDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
			if err := buf.Copy(datagram.Reader, link.Writer, buf.UpdateActivity(timer)); err != nil {
				return errors.New("failed to transport all UDP response").Base(err)
			}
			return nil
		}

		responseDonePost := task.OnSuccess(responseDone, task.Close(link.Writer))
		if err := task.Run(ctx, requestDone, responseDonePost); err != nil {
			return errors.New("connection ends").Base(err)
		}

		return nil
	}

	return errors.New("unsupported network: ", network)
}

// tcpRequestWriter lets the first available buffer share the request header's
// wire write. Its caller serializes the header and subsequent body writes.
type tcpRequestWriter struct {
	start func([]byte) (buf.Writer, error)
	body  buf.Writer
}

func (w *tcpRequestWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.body == nil {
		rest, first := buf.SplitFirst(mb)
		var payload []byte
		if first != nil {
			payload = first.Bytes()
		}
		body, err := w.start(payload)
		first.Release()
		if err != nil {
			buf.ReleaseMulti(rest)
			return errors.New("failed to write request").Base(err)
		}
		w.body, mb = body, rest
	}
	return w.body.WriteMultiBuffer(mb)
}
