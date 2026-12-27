package shadowsocks_2022

import (
	"context"
	"crypto/rand"
	"io"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core/runtime"
)

type Outbound struct {
	parent        *proxyman.Handler
	server        net.Destination
	method        *CipherMethod
	pskList       [][]byte
	finalPSK      []byte
	udpCodec      *UDPClientCodec
	user          *protocol.MemoryUser
	policyManager *policy.Instance
}

func NewClient(ctx context.Context, config *ClientConfig) (*Outbound, error) {
	instance := runtime.MustFromContext(ctx)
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

	return &Outbound{
		parent: proxyman.FromContext(ctx),
		server: net.Destination{
			Address: config.Address.AsAddress(),
			Port:    net.Port(config.Port),
			Network: net.Network_TCP,
		},
		method:        method,
		pskList:       pskList,
		finalPSK:      finalPSK,
		udpCodec:      udpCodec,
		user:          config.User.ToOutboundMemoryUser(),
		policyManager: instance.Policy,
	}, nil
}

func (o *Outbound) Name() string {
	return "shadowsocks-2022"
}

func (o *Outbound) Process(ctx context.Context, link *buf.Link) error {
	ob := session.OutboundFromContext(ctx)
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}

	destination := ob.Target
	network := destination.Network

	errors.LogInfo(ctx, "tunneling request to ", destination, " via ", o.server.NetAddr())

	serverDestination := o.server
	serverDestination.Network = network

	var conn net.Conn
	if err := retry.ExponentialBackoff(5, 100).On(func() error {
		var rawConn net.Conn
		var err error
		if network == net.Network_UDP {
			rawConn, err = o.parent.StreamSettings.FinalMask.DialUDP(ctx, serverDestination)
		} else {
			rawConn, err = o.parent.Transport.Dial(ctx, serverDestination)
		}
		if err != nil {
			return err
		}
		conn = o.parent.WrapStatConn(rawConn)
		return nil
	}); err != nil {
		return errors.New("failed to find an available destination").Base(err)
	}
	defer conn.Close()

	sessionPolicy := o.policyManager.ForLevel(0)
	if o.user != nil {
		sessionPolicy := o.policyManager.ForLevel(o.user.Level)
	}
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	ctx = policy.ContextWithBufferPolicy(ctx, sessionPolicy.Buffer)

	if network == net.Network_TCP {
		var clientSalt [32]byte
		clientSaltSlice := clientSalt[:o.method.KeySaltLength]
		if _, err := io.ReadFull(rand.Reader, clientSaltSlice); err != nil {
			return errors.New("failed to generate client salt").Base(err)
		}

		requestDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)

			var initialPayload []byte
			var firstBuf *buf.Buffer
			var remainingMB buf.MultiBuffer
			if timeoutReader, ok := link.Reader.(buf.TimeoutReader); ok {
				if mb, err := timeoutReader.ReadMultiBufferTimeout(0); err == nil && !mb.IsEmpty() {
					remainingMB, firstBuf = buf.SplitFirst(mb)
					initialPayload = firstBuf.Bytes()
				}
			}

			bodyWriter, err := WriteTCPRequest(conn, o.method, o.pskList, destination, clientSaltSlice, initialPayload)
			if firstBuf != nil {
				firstBuf.Release()
			}
			if err != nil {
				buf.ReleaseMulti(remainingMB)
				return errors.New("failed to write request").Base(err)
			}

			if !remainingMB.IsEmpty() {
				if err := bodyWriter.WriteMultiBuffer(remainingMB); err != nil {
					return err
				}
			}

			return buf.Copy(link.Reader, bodyWriter, buf.UpdateActivity(timer))
		}

		responseDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)

			responseReader, err := ReadTCPResponse(conn, o.method, o.finalPSK, clientSaltSlice)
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
		session, err := o.udpCodec.NewClientSession()
		if err != nil {
			return errors.New("failed to create client udp session").Base(err)
		}

		requestDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)

			writer := &UDPWriter{
				Writer:      conn,
				Destination: destination,
				Session:     session,
			}

			if err := buf.Copy(link.Reader, writer, buf.UpdateActivity(timer)); err != nil {
				return errors.New("failed to transport all UDP request").Base(err)
			}
			return nil
		}

		responseDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)

			reader := &UDPReader{
				Reader:  conn,
				Session: session,
			}

			if err := buf.Copy(reader, link.Writer, buf.UpdateActivity(timer)); err != nil {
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
