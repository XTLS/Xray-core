//go:build linux

package tproxy

import (
	goerrors "errors"
	"fmt"
	"net"
	"slices"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

type family int

func (f family) String() string {
	switch f {
	case 2:
		return "IPv4"
	case 10:
		return "IPv6"
	}
	return fmt.Sprintf("family(%d)", int(f))
}

var (
	families = []family{
		netlink.FAMILY_V4, netlink.FAMILY_V6,
	}
)

// add reports whether any rule or route was restored, even before an error.
func add() (bool, error) {
	var changed bool

	for _, f := range families {
		err := netlink.RuleAdd(
			f.rule(),
		)
		if err == nil {
			changed = true
		}
		// Reuse rules left by a crashed process.
		if goerrors.Is(err, unix.EEXIST) {
			err = nil
		}
		if err == nil {
			var p bool
			p, err = f.routePresent()
			if err == nil && !p {
				err = netlink.RouteReplace(
					f.route(),
				)
				if err == nil {
					changed = true
				}
			}
		}
		// The kernel has no IPv6.
		if f == netlink.FAMILY_V6 &&
			goerrors.Is(err, unix.EAFNOSUPPORT) {
			err = nil
		}
		if err != nil {
			return changed, errors.New(
				"failed to add rule and route for ", f,
			).Base(err)
		}
	}

	return changed, nil
}

func del() error {
	var errs []error
	for _, f := range families {
		err := netlink.RuleDel(
			f.rule(),
		)
		if err != nil {
			if !gone(err) {
				errs = append(
					errs,
					errors.New(
						"failed to remove rule for ",
						f, " ", fmt.Sprintf("%#x", Mark),
					).Base(err),
				)
			}
		}

		err = netlink.RouteDel(
			f.route(),
		)
		if err != nil {
			if !gone(err) {
				errs = append(
					errs,
					errors.New(
						"failed to remove route for ",
						f,
					).Base(err),
				)
			}
		}
	}

	return errors.Combine(errs...)
}

// ip rule add fwmark Mark lookup Table pref RulePriority.
func (f family) rule() *netlink.Rule {
	r := netlink.NewRule()

	r.Family = int(f)
	r.Mark = Mark
	r.Table = Table
	r.Priority = RulePriority

	return r
}

// ip route add local default dev lo table Table.
func (f family) route() *netlink.Route {
	r := netlink.Route{
		LinkIndex: 1,
		Table:     Table,
		Type:      unix.RTN_LOCAL,
	}
	switch int(f) {
	case netlink.FAMILY_V4:
		r.Dst = &net.IPNet{
			IP:   net.IPv4zero,
			Mask: net.CIDRMask(0, 32),
		}
		r.Scope = netlink.SCOPE_HOST
	case netlink.FAMILY_V6:
		r.Dst = &net.IPNet{
			IP:   net.IPv6zero,
			Mask: net.CIDRMask(0, 128),
		}
		r.Scope = netlink.SCOPE_UNIVERSE
	}
	return &r
}

func (f family) routePresent() (bool, error) {
	routes, err := netlink.RouteListFiltered(
		int(f),
		f.route(),
		netlink.RT_FILTER_TABLE|
			netlink.RT_FILTER_DST|
			netlink.RT_FILTER_TYPE|
			netlink.RT_FILTER_SCOPE|
			netlink.RT_FILTER_OIF,
	)
	if err != nil {
		return false, err
	}
	return len(routes) > 0, nil
}

func gone(err error) bool {
	return slices.ContainsFunc(
		[]syscall.Errno{
			unix.ENOENT, unix.ESRCH, unix.EAFNOSUPPORT,
		},
		func(e syscall.Errno) bool {
			return goerrors.Is(err, e)
		},
	)
}
