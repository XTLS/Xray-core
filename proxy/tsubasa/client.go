package tsubasa

import (
	"context"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy/tsubasa/tunnel"
)

// maxFlows is the maximum number of targets of a UDP connection. If there are more, the oldest is closed.
const maxFlows = 256

// Client is a Tsubasa outbound.
type Client struct {
	server        *protocol.ServerSpec
	policyManager *policy.Instance
	tunnel        *tunnel.Client
}

// NewClient creates a Tsubasa outbound. It does not connect to the server until there is traffic.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	parent := proxyman.FromContext(ctx)
	if parent.StreamSettings == nil {
		return nil, errors.New("Tsubasa: missing transport settings")
	}
	if config.Server == nil {
		return nil, errors.New("Tsubasa: no target server found")
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("Tsubasa: failed to get server spec").Base(err)
	}
	if server.User == nil {
		return nil, errors.New("Tsubasa: no password")
	}
	account, ok := server.User.Account.(*MemoryAccount)
	if !ok {
		return nil, errors.New("Tsubasa: not a Tsubasa account")
	}
	destination := server.Destination
	destination.Network = net.Network_UDP

	return &Client{
		server:        server,
		policyManager: runtime.MustFromContext(ctx).Policy,
		tunnel: tunnel.NewClient(ctx, tunnel.ClientConfig{
			Key:        account.key,
			Look:       config.Look.look(),
			ServerName: config.ServerName,
			MTU:        int(config.Mtu),
			Limiter:    tunnel.NewLimiter(config.MaxRate),
			Dial: func(ctx context.Context) (net.Conn, error) {
				conn, err := parent.StreamSettings.FinalMask.DialUDP(ctx, destination)
				if err != nil {
					return nil, err
				}
				growBuffers(conn)
				return parent.WrapStatConn(conn), nil
			},
		}),
	}, nil
}

// growBuffers increases the socket buffers. The defaults of the operating systems only hold a few dozen
// datagrams, which get lost if the process is not scheduled for a moment.
func growBuffers(conn any) {
	if w, ok := conn.(*net.PacketConnWrapper); ok {
		conn = w.PacketConn
	}
	if c, ok := conn.(interface {
		SetReadBuffer(bytes int) error
		SetWriteBuffer(bytes int) error
	}); ok {
		const size = 4 << 20
		// The system may set a lower limit, which is fine.
		_ = c.SetReadBuffer(size)
		_ = c.SetWriteBuffer(size)
	}
}

// Name implements proxy.Outbound.
func (c *Client) Name() string {
	return "tsubasa"
}

// Close implements common.Closable.
func (c *Client) Close() error {
	return c.tunnel.Close()
}

// Process implements proxy.Outbound.
func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	ob := session.OutboundFromContext(ctx)
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	target := ob.Target

	sessionPolicy := c.policyManager.ForLevel(c.server.User.Level)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	if target.Network == net.Network_UDP {
		return c.processUDP(ctx, link, target, timer, sessionPolicy.Timeouts.DownlinkOnly)
	}

	stream, err := c.tunnel.Open(ctx, target.NetAddr())
	if err != nil {
		return errors.New("failed to open a stream").Base(err)
	}
	defer closeStream(stream)
	errors.LogInfo(ctx, "tunneling request to ", target, " via ", c.server.Destination.NetAddr())

	requestDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		// The request goes together with its first payload if that is available soon. If not, the target may
		// be the one to send first.
		if err := buf.CopyOnceTimeout(link.Reader, stream, 100*time.Millisecond); err != nil && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
			if errors.Cause(err) != io.EOF {
				return errors.New("failed to write the first payload").Base(err)
			}
		}
		stream.Start()
		if err := buf.Copy(link.Reader, stream, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transfer request").Base(err)
		}
		stream.CloseWrite()
		return nil
	}
	responseDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		if err := buf.Copy(stream, link.Writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transfer response").Base(err)
		}
		return nil
	}
	if err := task.Run(ctx, requestDone, task.OnSuccess(responseDone, task.Close(link.Writer))); err != nil {
		stream.Abort()
		return errors.New("connection ends").Base(err)
	}
	return nil
}

func closeStream(stream *tunnel.Stream) {
	stream.CloseWrite()
	stream.CloseRead()
}

func (c *Client) processUDP(ctx context.Context, link *buf.Link, target net.Destination, timer *signal.ActivityTimer, downlinkOnly time.Duration) error {
	flows := &flows{
		client: c,
		ctx:    ctx,
		target: target,
		writer: link.Writer,
		timer:  timer,
		open:   make(map[net.Destination]*tunnel.Stream),
	}
	defer flows.close()
	if err := task.Run(ctx, func() error { return buf.Copy(link.Reader, flows, buf.UpdateActivity(timer)) }); err != nil {
		return errors.New("connection ends").Base(err)
	}
	// The targets cannot signal that they have finished, so the timer has to end this.
	timer.SetTimeout(downlinkOnly)
	<-ctx.Done()
	return nil
}

// flows are the tunnel flows of a UDP connection, one for each target.
type flows struct {
	client *Client
	ctx    context.Context
	target net.Destination
	timer  *signal.ActivityTimer

	writing sync.Mutex
	writer  buf.Writer

	mu    sync.Mutex
	open  map[net.Destination]*tunnel.Stream // nil after close
	order []net.Destination                  // the keys of open, the oldest first
}

// WriteMultiBuffer implements buf.Writer.
func (f *flows) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for i, b := range mb {
		target := f.target
		if b.UDP != nil {
			target = *b.UDP
			b.UDP = nil
		}
		stream, err := f.to(target)
		if err != nil {
			buf.ReleaseMulti(mb[i:])
			return err
		}
		// If the flow has ended this datagram is lost, and the next one opens a new flow.
		if stream.WriteMultiBuffer(buf.MultiBuffer{b}) != nil {
			f.forget(target, stream)
		}
	}
	return nil
}

func (f *flows) to(target net.Destination) (*tunnel.Stream, error) {
	f.mu.Lock()
	stream := f.open[target]
	f.mu.Unlock()
	if stream != nil {
		return stream, nil
	}
	stream, err := f.client.tunnel.OpenFlow(f.ctx, target.NetAddr())
	if err != nil {
		return nil, errors.New("failed to open a flow").Base(err)
	}
	errors.LogInfo(f.ctx, "tunneling datagrams to ", target, " via ", f.client.server.Destination.NetAddr())
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.open == nil {
		closeStream(stream)
		return nil, errors.New("connection has ended")
	}
	if len(f.order) >= maxFlows {
		closeStream(f.open[f.order[0]])
		delete(f.open, f.order[0])
		f.order = f.order[1:]
	}
	f.open[target], f.order = stream, append(f.order, target)
	go f.read(target, stream)
	return stream, nil
}

func (f *flows) read(target net.Destination, stream *tunnel.Stream) {
	for {
		mb, err := stream.ReadMultiBuffer()
		if err != nil {
			f.forget(target, stream)
			return
		}
		for _, b := range mb {
			b.UDP = &target
		}
		f.timer.Update()
		f.writing.Lock()
		err = f.writer.WriteMultiBuffer(mb)
		f.writing.Unlock()
		if err != nil {
			f.forget(target, stream)
			return
		}
	}
}

func (f *flows) forget(target net.Destination, stream *tunnel.Stream) {
	closeStream(stream)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.open[target] == stream {
		delete(f.open, target)
		f.order = slices.DeleteFunc(f.order, func(d net.Destination) bool { return d == target })
	}
}

func (f *flows) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, stream := range f.open {
		closeStream(stream)
	}
	f.open = nil
}

var _ common.Closable = (*Client)(nil)
