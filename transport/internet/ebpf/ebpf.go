package ebpf

import (
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/ebpf/internal/tproxy"
)

// Mark selects the local delivery route. Do not use it as a socket mark.
const Mark = tproxy.Mark

// WatchOptions configures interface selection, listener lookup, and reconciliation.
type WatchOptions struct {
	// Patterns selects interfaces using path.Match globs. Exclusions (!glob) take precedence.
	Patterns []string
	// ListenOn identifies the transparent listener. An unspecified IP allows
	// both families, provided a listener exists for each.
	ListenOn netip.AddrPort
	// Networks selects TCP, UDP, or both.
	Networks []net.Network
	// SyncInterval defaults to 30 seconds. Negative values are invalid.
	SyncInterval time.Duration
}

// Check validates the watch options.
func (o WatchOptions) Check() error {
	em := "watch options: "

	if len(o.Patterns) == 0 {
		return errors.New(
			em + "interfaces patterns are required",
		)
	}

	if err := checkPatterns(o.Patterns); err != nil {
		return errors.New(em).Base(err)
	}

	if !o.ListenOn.IsValid() || o.ListenOn.Port() == 0 {
		return errors.New(
			em + "listen on address is invalid",
		)
	}

	if !net.HasNetwork(o.Networks, net.Network_TCP) &&
		!net.HasNetwork(o.Networks, net.Network_UDP) {
		return errors.New(
			em+"no tcp or udp in networks ", o.Networks,
		)
	}

	if o.SyncInterval < 0 {
		return errors.New(
			em + "interfaces sync interval must not be negative",
		)
	}

	return nil
}

func checkPatterns(patterns []string) error {
	for _, p := range patterns {
		glob, _ := strings.CutPrefix(p, "!")
		if _, err := path.Match(glob, ""); err != nil {
			return errors.New("bad interface pattern ", p).Base(err)
		}
	}
	return nil
}

func match(patterns []string, name string) (bool, error) {
	var included bool
	for _, p := range patterns {
		glob, exclude := strings.CutPrefix(p, "!")
		ok, err := path.Match(glob, name)
		if err != nil {
			return false, errors.New(
				"bad interface pattern ", p,
			).Base(err)
		}
		if !ok {
			continue
		}
		if exclude {
			return false, nil
		}
		included = true
	}
	return included, nil
}
