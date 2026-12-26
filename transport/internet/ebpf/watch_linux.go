//go:build linux

package ebpf

import (
	"context"
	goerrors "errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/transport/internet/ebpf/internal/tproxy"
	"golang.org/x/sys/unix"
)

const (
	defaultSyncInterval       = 30 * time.Second
	linkListAttempts          = 5
	subscriptionRetryInterval = time.Second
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
	cancel context.CancelFunc
	opts   WatchOptions

	links  func() ([]netlink.Link, error)
	attach func(
		index int, listenOn netip.AddrPort, networks []net.Network,
	) (attached, error)

	// mu protects attachments during sync, Close and Decisions.
	mu          sync.Mutex
	wg          sync.WaitGroup
	attachments map[int]attachment // ifindex survives renames
	kick        *signal.Notifier   // coalesces netlink events
}

// Watch attaches to matching interfaces as they appear, even if none match at startup.
// Start listeners before Watch and keep them open until Close returns.
// Canceling ctx does not stop the watcher. Call Close to stop it.
func Watch(ctx context.Context, opts WatchOptions) (*Watcher, error) {
	if err := opts.Check(); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(
		context.WithoutCancel(ctx),
	)

	w := &Watcher{
		cancel:      cancel,
		opts:        opts,
		links:       netlink.LinkList,
		attach:      attach,
		attachments: make(map[int]attachment),
		kick:        signal.NewNotifier(),
	}

	if w.opts.SyncInterval <= 0 {
		w.opts.SyncInterval = defaultSyncInterval
	}

	if err := w.sync(ctx); err != nil {
		cancel()
		if cerr := w.close(); cerr != nil {
			err = errors.Combine(err, cerr)
		}
		return nil, err
	}

	if len(w.attachments) == 0 {
		errors.LogWarning(
			ctx,
			"no interface matches ",
			w.opts.Patterns, " yet, waiting for one",
		)
	}

	w.wg.Go(func() { w.run(ctx) })

	w.wg.Go(func() { w.watchSubscription(ctx, "links", w.watchLinks) })
	w.wg.Go(func() { w.watchSubscription(ctx, "routes", w.watchRoutes) })
	w.wg.Go(func() { w.watchSubscription(ctx, "rules", w.watchRules) })

	register(w)

	return w, nil
}

func (w *Watcher) run(ctx context.Context) {
	t := time.NewTicker(w.opts.SyncInterval)
	defer t.Stop()

	s := func(ctx context.Context) {
		if err := w.sync(ctx); err != nil {
			errors.LogWarningInner(
				ctx, err, "failed to update attached interfaces",
			)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s(ctx)
		case <-w.kick.Wait():
			s(ctx)
		}
	}
}

func (w *Watcher) subscriptionError(
	ctx context.Context, source string, err error,
) {
	if ctx.Err() != nil {
		return
	}

	errors.LogWarningInner(
		ctx, err,
		"netlink notification from ", source,
	)
	w.kick.Signal()
}

// watchSubscription cancels each attempt to release its socket before retrying.
// Subscribers must check ctx.Done() because netlink may leave channels open.
func (w *Watcher) watchSubscription(
	ctx context.Context, source string, subscribe func(context.Context) error,
) {
	for ctx.Err() == nil {
		attempt, cancel := context.WithCancel(ctx)
		err := subscribe(attempt)
		cancel()
		if ctx.Err() != nil {
			return
		}
		w.subscriptionError(ctx, source, err)

		timer := time.NewTimer(subscriptionRetryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (w *Watcher) watchLinks(ctx context.Context) error {
	linkUpdates := make(chan netlink.LinkUpdate, 1)

	ecb := func(err error) {
		w.subscriptionError(
			ctx, "links", err,
		)
	}

	err := netlink.LinkSubscribeWithOptions(
		linkUpdates,
		ctx.Done(),
		netlink.LinkSubscribeOptions{
			ErrorCallback: ecb,
		},
	)
	if err != nil {
		return err
	}

	// Catch changes since the last sync.
	w.kick.Signal()

	// Drain pending sends while netlink closes the subscription on cancellation.
	for range linkUpdates {
		w.kick.Signal()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("updates channel closed")
}

func (w *Watcher) watchRoutes(ctx context.Context) error {
	routeUpdates := make(chan netlink.RouteUpdate, 1)

	ecb := func(err error) {
		w.subscriptionError(
			ctx, "routes", err,
		)
	}

	err := netlink.RouteSubscribeWithOptions(
		routeUpdates,
		ctx.Done(),
		netlink.RouteSubscribeOptions{
			ErrorCallback: ecb,
		},
	)
	if err != nil {
		return err
	}

	w.kick.Signal()

	// Drain pending sends while netlink closes the subscription on cancellation.
	for ru := range routeUpdates {
		if ru.Type == unix.RTM_DELROUTE && ru.Table == tproxy.Table {
			w.kick.Signal()
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("updates channel closed")
}

func (w *Watcher) watchRules(ctx context.Context) error {
	ns, err := nl.Subscribe(
		unix.NETLINK_ROUTE, unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE,
	)
	if err != nil {
		return err
	}
	defer ns.Close()

	stop := context.AfterFunc(ctx, ns.Close)
	defer stop()

	w.kick.Signal()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		msgs, _, err := ns.Receive()
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Type == unix.RTM_DELRULE {
				w.kick.Signal()
			}
		}
	}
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

// Close stops the watcher and detaches programs. Call again to retry failed cleanup.
func (w *Watcher) Close() error {
	unregister(w)
	w.cancel()
	w.wg.Wait()
	return w.close()
}

func (w *Watcher) close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	var errs []error
	for i, s := range w.attachments {
		if err := s.Close(); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(w.attachments, i)
	}
	return errors.Combine(errs...)
}

// Decisions returns packet counts per interface since its last attachment.
// If a read fails, it returns the other counts alongside the error.
func (w *Watcher) Decisions() (map[string]map[string]uint64, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	var errs []error
	d := make(map[string]map[string]uint64, len(w.attachments))
	for ifindex, a := range w.attachments {
		c, err := a.Decisions()
		if err != nil {
			errs = append(
				errs, errors.New(
					"failed to read ", iface(a.name, ifindex),
				).Base(err),
			)
			continue
		}
		d[a.name] = c
	}
	return d, combine(errs)
}
