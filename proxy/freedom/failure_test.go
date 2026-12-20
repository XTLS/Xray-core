package freedom

import (
	"errors"
	"net"
	"syscall"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/retry"
)

func TestDiagnosticsPreserveCauses(t *testing.T) {
	dns := &net.DNSError{IsNotFound: true}
	err := retry.Timed(1, 0).On(func() error { return lookupFailure("example.invalid", dns) })
	var last interface{ LastAttempt() error }
	if !errors.As(err, &last) || !errors.Is(last.LastAttempt(), dns) {
		t.Fatal(err)
	}
	tcp := transferFailure(syscall.EPIPE, false, xnet.Network_TCP)
	if !errors.Is(tcp, syscall.EPIPE) || tcp.(transferError).RelayStage() != "down_copy" {
		t.Fatal(tcp)
	}
	if transferFailure(syscall.EPIPE, true, xnet.Network_UDP) != syscall.EPIPE {
		t.Fatal("UDP changed")
	}
}
