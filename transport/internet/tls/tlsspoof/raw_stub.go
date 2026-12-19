//go:build !linux && !darwin && !freebsd && !(windows && (amd64 || 386))

package tlsspoof

import (
	"errors"
	"net"
)

const PlatformSupported = false

func newRawSpoofer(conn net.Conn, method Method, confirm confirmConfig) (rawSpoofer, error) {
	return nil, errors.New("tls_spoof: unsupported platform")
}
