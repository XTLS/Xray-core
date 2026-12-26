//go:build linux

package ebpf

import (
	"context"
	goerrors "errors"
	"fmt"
	"io"
	"net/netip"
	"sync"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/ebpf/internal/tproxy"
)

const (
	linkListAttempts = 5
)

type attached interface {
	io.Closer
	Attached(int) (bool, error)
	Decisions() (map[string]uint64, error)
}

func attach(
	index int, listenOn netip.AddrPort, networks []net.Network,
) (attached, error) {
	a, err := tproxy.Attach(index, listenOn, networks)
	if err != nil {
		// Avoid returning a typed nil.
		return nil, err
	}
	return a, nil
}

type attachment struct {
	name string
	// A failed Close may already have detached the program.
	closing bool
	attached
}

func iface(name string, ifindex int) string {
	return fmt.Sprintf("%s (ifindex %d)", name, ifindex)
}

// Watcher keeps the tproxy program attached to every matching interface.
type Watcher struct {
	opts WatchOptions

	links  func() ([]netlink.Link, error)
	attach func(
		index int, listenOn netip.AddrPort, networks []net.Network,
	) (attached, error)

	// mu protects attachments during sync, Close and Decisions.
	mu          sync.Mutex
	attachments map[int]attachment // ifindex survives renames
}

func (w *Watcher) sync(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	var errs []error

	// Repair policy routes even if interface enumeration fails.
	changed, err := tproxy.Ensure()
	if err != nil {
		errs = append(errs, err)
	}
	if changed {
		errors.LogWarning(
			ctx, "restored missing eBPF policy rule or route",
		)
	}

	links, err := w.list()
	if err != nil {
		errs = append(errs, errors.New("failed to list interfaces").Base(err))
		return combine(errs)
	}

	desired := make(map[int]struct{})

	for _, l := range links {
		name, ifindex := l.Attrs().Name, l.Attrs().Index

		matched, err := match(w.opts.Patterns, name)
		if err != nil {
			errs = append(errs, err)
		}
		if !matched {
			continue
		}

		desired[ifindex] = struct{}{}
		if a, ok := w.attachments[ifindex]; ok {
			if !a.closing {
				live, err := a.Attached(ifindex)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				if live {
					a.name = name
					w.attachments[ifindex] = a
					continue
				}
				a.closing = true
				w.attachments[ifindex] = a
			}
			if err := a.Close(); err != nil {
				errs = append(errs, err)
				continue
			}
			delete(w.attachments, ifindex)
		}

		c, err := w.attach(ifindex, w.opts.ListenOn, w.opts.Networks)
		if err != nil {
			errs = append(
				errs, errors.New(
					"failed to attach ", iface(name, ifindex),
				).Base(err),
			)
		} else {
			w.attachments[ifindex] = attachment{name: name, attached: c}
			errors.LogInfo(
				ctx, "attached ", iface(name, ifindex),
			)
		}
	}

	for ifindex, s := range w.attachments {
		if _, ok := desired[ifindex]; ok {
			continue
		}
		s.closing = true
		w.attachments[ifindex] = s
		if err := s.Close(); err != nil {
			errs = append(
				errs, errors.New(
					"failed to detach ", iface(s.name, ifindex),
				).Base(err),
			)
			continue
		}
		delete(w.attachments, ifindex)
		errors.LogInfo(
			ctx, "detached ", iface(s.name, ifindex),
		)
	}

	return combine(errs)
}

// combine preserves a single error without errors.Combine's multi-error wrapper.
func combine(errs []error) error {
	if len(errs) == 1 {
		return errs[0]
	}
	return errors.Combine(errs...)
}

// list retries interrupted dumps so missing entries never trigger detachment.
func (w *Watcher) list() ([]netlink.Link, error) {
	for range linkListAttempts {
		l, err := w.links()
		if err == nil {
			return l, nil
		}
		if !goerrors.Is(err, netlink.ErrDumpInterrupted) {
			return nil, err
		}
	}
	return nil, netlink.ErrDumpInterrupted
}
