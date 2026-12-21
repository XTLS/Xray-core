package internet

import (
	"context"
	goerrors "errors"
	"syscall"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type originalDestinationKey struct{}

// ContextWithOriginalDestination attaches the destination before redirection to ctx.
func ContextWithOriginalDestination(ctx context.Context, dest net.Destination) context.Context {
	return context.WithValue(ctx, originalDestinationKey{}, dest)
}

// OriginalDestinationFromContext returns the destination recorded by the listener.
func OriginalDestinationFromContext(ctx context.Context) (net.Destination, bool) {
	dest, ok := ctx.Value(originalDestinationKey{}).(net.Destination)
	return dest, ok
}

// OriginalDestination reads the destination of an accepted connection before redirection.
func OriginalDestination(conn stat.Connection, sockopt *SocketConfig) (net.Destination, error) {
	if sockopt == nil {
		return net.Destination{}, nil
	}

	switch sockopt.Tproxy {
	case SocketConfig_Redirect:
		for {
			switch wrapped := conn.(type) {
			case interface{ NetConn() net.Conn }:
				conn = wrapped.NetConn()
			case interface{ Raw() net.Conn }:
				conn = wrapped.Raw()
			default:
				return GetOriginalDestination(conn)
			}
		}
	case SocketConfig_TProxy:
		return net.DestinationFromAddr(conn.LocalAddr()), nil
	default:
		return net.Destination{}, nil
	}
}

// CaptureOriginalDestination records the original target before a transport wraps the socket.
func CaptureOriginalDestination(ctx context.Context, conn stat.Connection, sockopt *SocketConfig) context.Context {
	if sockopt == nil || !sockopt.ReceiveOriginalDestAddress {
		return ctx
	}
	if _, ok := OriginalDestinationFromContext(ctx); ok {
		return ctx
	}
	dest, err := OriginalDestination(conn, sockopt)
	if err != nil {
		errors.LogInfoInner(ctx, err, "failed to get original destination")
	}
	return ContextWithOriginalDestination(ctx, dest)
}

func isTCPSocket(network string) bool {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return true
	default:
		return false
	}
}

func isUDPSocket(network string) bool {
	switch network {
	case "udp", "udp4", "udp6":
		return true
	default:
		return false
	}
}

func (v *SocketConfig) ParseTFOValue() int {
	if v.Tfo == 0 {
		return -1
	}
	tfo := int(v.Tfo)
	if tfo < 0 {
		tfo = 0
	}
	return tfo
}

// Dial should fail on bind errors, return this to indicate such errors.
type BindError struct {
	err error
}

func (e *BindError) Unwrap() error {
	return e.err
}

func (e *BindError) Error() string {
	return "failed to bind to interface: " + e.err.Error()
}

func NewBindError(err error) *BindError {
	return &BindError{
		err: err,
	}
}

// IsDatagramTooLarge reports whether a read failed because the datagram is larger than the buffer (WSAEMSGSIZE),
// only Windows takes that for an error. The next read is fine.
func IsDatagramTooLarge(err error) bool {
	return goerrors.Is(err, syscall.Errno(10040))
}
