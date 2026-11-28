package proxy

import (
	"context"
	"io"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

// DispatchStream connects an established inbound codec to its route.
// The decoder still sees client activity while the route is not reading.
func DispatchStream(ctx context.Context, conn io.Closer, timeouts policy.Timeout, dispatcher routing.Dispatcher, dest net.Destination, reader buf.Reader, writer buf.Writer, first ...*buf.Buffer) error {
	ctx, cancel := context.WithCancelCause(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() { cancel(nil) }, timeouts.ConnectionIdle)
	defer timer.SetTimeout(0)
	context.AfterFunc(ctx, func() { conn.Close() })

	in := buf.NewInbox(ctx, policy.BufferPolicyFromContext(ctx).PerConnection)
	if err := in.WriteMultiBuffer(first); err != nil {
		return err
	}
	go func() {
		if err := buf.Copy(reader, in, buf.UpdateActivity(timer)); err != nil {
			cancel(err)
			return
		}
		timer.SetTimeout(timeouts.DownlinkOnly)
		in.Close()
	}()
	out := &streamResponse{Writer: writer, timer: timer, idle: timeouts.UplinkOnly}
	err := task.Run(ctx, func() error {
		return dispatcher.DispatchLink(ctx, dest, &transport.Link{Reader: in, Writer: out})
	})
	if cause := context.Cause(ctx); cause != nil && cause != ctx.Err() {
		return cause
	}
	return err
}

type streamResponse struct {
	buf.Writer
	timer *signal.ActivityTimer
	idle  time.Duration
}

func (w *streamResponse) WriteMultiBuffer(batch buf.MultiBuffer) error {
	w.timer.Update()
	return w.Writer.WriteMultiBuffer(batch)
}

func (w *streamResponse) Close() error {
	w.timer.SetTimeout(w.idle)
	return common.Close(w.Writer)
}

func (w *streamResponse) Interrupt() { common.Interrupt(w.Writer) }

func (w *streamResponse) MuxReplyDestination() (buf.Writer, func(buf.Writer) buf.Writer) {
	return w, nil
}
