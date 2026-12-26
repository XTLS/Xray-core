package trojan

import (
	"context"
	"time"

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
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Client is a inbound handler for trojan protocol
type Client struct {
	parent        *proxyman.Handler
	destination   net.Destination
	authinfo      *MemoryAccount
	user          *protocol.MemoryUser
	policyManager *policy.Instance
}

// NewClient create a new trojan client.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	instance := runtime.MustFromContext(ctx)
	dest, err := protocol.NewServerDestination(config.Address, config.Port)
	if err != nil {
		return nil, errors.New("failed to get server destination").Base(err)
	}
	authinfo, err := config.Authinfo.AsAccount()
	if err != nil {
		return nil, errors.New("user account for authentication is not valid").Base(err)
	}

	client := &Client{
		parent:        proxyman.FromContext(ctx),
		destination:   dest,
		authinfo:      authinfo.(*MemoryAccount),
		user:          config.User.ToOutboundMemoryUser(),
		policyManager: instance.Policy,
	}
	return client, nil
}

func (c *Client) Name() string {
	return "trojan"
}

// Process implements OutboundHandler.Process().
func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	ob := session.OutboundFromContext(ctx)
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}

	destination := ob.Target
	network := destination.Network

	dest := c.destination
	var conn stat.Connection

	err := retry.ExponentialBackoff(5, 100).On(func() error {
		rawConn, err := c.parent.Transport.Dial(ctx, dest)
		if err != nil {
			return err
		}

		conn = c.parent.WrapStatConn(rawConn)
		return nil
	})
	if err != nil {
		return errors.New("failed to find an available destination").Base(err)
	}
	errors.LogInfo(ctx, "tunneling request to ", destination, " via ", dest.NetAddr())

	defer conn.Close()

	user := c.user
	account := c.authinfo

	sessionPolicy := c.policyManager.ForLevel(0)
	if user != nil {
		sessionPolicy = c.policyManager.ForLevel(user.Level)
	}
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	postRequest := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)

		bufferWriter := buf.NewBufferedWriter(buf.NewWriter(conn))

		connWriter := &ConnWriter{
			Writer:  bufferWriter,
			Target:  destination,
			Account: account,
		}

		var bodyWriter buf.Writer
		if destination.Network == net.Network_UDP {
			bodyWriter = &PacketWriter{Writer: connWriter, Target: destination}
		} else {
			bodyWriter = connWriter
		}

		// write some request payload to buffer
		if err = buf.CopyOnceTimeout(link.Reader, bodyWriter, time.Millisecond*100); err != nil && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
			return errors.New("failed to write A request payload").Base(err)
		}

		// Flush; bufferWriter.WriteMultiBuffer now is bufferWriter.writer.WriteMultiBuffer
		if err = bufferWriter.SetBuffered(false); err != nil {
			return errors.New("failed to flush payload").Base(err)
		}

		// Send header if not sent yet
		if _, err = connWriter.Write([]byte{}); err != nil {
			return err
		}

		if err = buf.Copy(link.Reader, bodyWriter, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transfer request payload").Base(err)
		}

		return nil
	}

	getResponse := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)

		var reader buf.Reader
		if network == net.Network_UDP {
			reader = &PacketReader{
				Reader: conn,
			}
		} else {
			reader = buf.NewReader(conn)
		}
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}

	responseDoneAndCloseWriter := task.OnSuccess(getResponse, task.Close(link.Writer))
	if err := task.Run(ctx, postRequest, responseDoneAndCloseWriter); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}
