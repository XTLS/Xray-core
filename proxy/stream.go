package proxy

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/signal/done"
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
			// The outbound can stop reading the upload while its reply is still live.
			if !buf.IsWriteError(err) || !errors.Is(err, io.ErrClosedPipe) {
				cancel(err)
				return
			}
		}
		timer.SetTimeout(timeouts.DownlinkOnly)
		in.Close()
	}()
	out := &streamResponse{Writer: writer, timer: timer, idle: timeouts.UplinkOnly, done: done.New()}
	err := task.Run(ctx, func() error {
		if err := dispatcher.DispatchLink(ctx, dest, &transport.Link{Reader: in, Writer: out}); err != nil {
			return err
		}
		select {
		case <-out.done.Wait():
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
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
	done  *done.Instance
}

func (w *streamResponse) WriteMultiBuffer(batch buf.MultiBuffer) error {
	w.timer.Update()
	return w.Writer.WriteMultiBuffer(batch)
}

func (w *streamResponse) Close() error {
	defer w.done.Close()
	defer w.timer.SetTimeout(w.idle)
	return common.Close(w.Writer)
}

func (w *streamResponse) Interrupt() {
	defer w.done.Close()
	common.Interrupt(w.Writer)
}

func (w *streamResponse) MuxReplyDestination() (buf.Writer, func(buf.Writer) buf.Writer) {
	return w, nil
}
