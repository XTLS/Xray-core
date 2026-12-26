package shadowsocks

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

// Client is a inbound handler for Shadowsocks protocol
type Client struct {
	parent        *proxyman.Handler
	destination   net.Destination
	authinfo      *MemoryAccount
	user          *protocol.MemoryUser
	policyManager *policy.Instance
}

// NewClient create a new Shadowsocks client.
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
	return "shadowsocks"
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
	dest.Network = network
	var conn stat.Connection

	err := retry.ExponentialBackoff(5, 100).On(func() error {
		var rawConn stat.Connection
		var err error
		if network == net.Network_UDP {
			rawConn, err = c.parent.StreamSettings.FinalMask.DialUDP(ctx, dest)
		} else {
			rawConn, err = c.parent.Transport.Dial(ctx, dest)
		}
		if err != nil {
			return err
		}
		conn = c.parent.WrapStatConn(rawConn)

		return nil
	})
	if err != nil {
		return errors.New("failed to find an available destination").Base(err)
	}
	errors.LogInfo(ctx, "tunneling request to ", destination, " via ", network, ":", dest.NetAddr())

	defer conn.Close()

	user := c.user
	authinfo := c.authinfo

	request := &protocol.RequestHeader{
		Version:  Version,
		Address:  destination.Address,
		Port:     destination.Port,
		User:     user,
		Authinfo: authinfo,
	}
	if destination.Network == net.Network_TCP {
		request.Command = protocol.RequestCommandTCP
	} else {
		request.Command = protocol.RequestCommandUDP
	}

	sessionPolicy := c.policyManager.ForLevel(0)
	if user != nil {
		sessionPolicy = c.policyManager.ForLevel(user.Level)
	} else {
		// user is not guaranteed to exist after user/auth seperation, while
		// the UDP path and validator of shadowsocks are symmetric to both
		// inbound and outbound
		user = &protocol.MemoryUser{}
		user.Account = authinfo
	}
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	if request.Command == protocol.RequestCommandTCP {
		requestDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
			bufferedWriter := buf.NewBufferedWriter(buf.NewWriter(conn))
			bodyWriter, err := WriteTCPRequest(request, bufferedWriter)
			if err != nil {
				return errors.New("failed to write request").Base(err)
			}

			if err = buf.CopyOnceTimeout(link.Reader, bodyWriter, time.Millisecond*100); err != nil && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
				return errors.New("failed to write A request payload").Base(err)
			}

			if err := bufferedWriter.SetBuffered(false); err != nil {
				return err
			}

			return buf.Copy(link.Reader, bodyWriter, buf.UpdateActivity(timer))
		}

		responseDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)

			responseReader, err := ReadTCPResponse(authinfo, conn)
			if err != nil {
				return err
			}

			return buf.Copy(responseReader, link.Writer, buf.UpdateActivity(timer))
		}

		responseDoneAndCloseWriter := task.OnSuccess(responseDone, task.Close(link.Writer))
		if err := task.Run(ctx, requestDone, responseDoneAndCloseWriter); err != nil {
			return errors.New("connection ends").Base(err)
		}

		return nil
	}

	if request.Command == protocol.RequestCommandUDP {

		requestDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)

			writer := &UDPWriter{
				Writer:  conn,
				Request: request,
			}

			if err := buf.Copy(link.Reader, writer, buf.UpdateActivity(timer)); err != nil {
				return errors.New("failed to transport all UDP request").Base(err)
			}
			return nil
		}

		responseDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
			reader := &UDPReader{
				Reader: conn,
				User:   user,
			}

			if err := buf.Copy(reader, link.Writer, buf.UpdateActivity(timer)); err != nil {
				return errors.New("failed to transport all UDP response").Base(err)
			}
			return nil
		}

		responseDoneAndCloseWriter := task.OnSuccess(responseDone, task.Close(link.Writer))
		if err := task.Run(ctx, requestDone, responseDoneAndCloseWriter); err != nil {
			return errors.New("connection ends").Base(err)
		}

		return nil
	}

	return nil
}
