//go:build linux

package tproxy

import (
	"net/netip"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// Attachment is the tproxy program attached to one interface.
type Attachment struct {
	objs bpfObjects
	link link.Link

	mu             sync.Mutex
	linkClosed     bool
	routesReleased bool
	objsClosed     bool
}

// Attach installs a TCX ingress program targeting listenOn for the selected networks.
func Attach(
	index int, listenOn netip.AddrPort, networks []net.Network,
) (*Attachment, error) {
	s := new(Attachment)

	// Variables can be set only before loading.
	spec, err := loadBpf()
	if err != nil {
		return nil, errors.New(
			"failed to read the embedded eBPF program",
		).Base(err)
	}

	var bs bpfSpecs

	if err := spec.Assign(&bs); err != nil {
		return nil, errors.New(
			"tproxy spec lacks expected variables",
		).Base(err)
	}

	if err := bs.XrayPort.Set(listenOn.Port()); err != nil {
		return nil, errors.New(
			"failed to set xray port ", listenOn.Port(),
		).Base(err)
	}

	addr := listenOn.Addr().Unmap()

	var family uint8

	switch {
	case addr.IsUnspecified():
		family = unix.AF_UNSPEC
	case addr.Is4():
		family = unix.AF_INET
	case addr.Is6():
		family = unix.AF_INET6
	default:
		return nil, errors.New(
			"invalid address ", addr,
		)
	}

	if err := bs.XrayFamily.Set(family); err != nil {
		return nil, errors.New(
			"failed to set xray family from ", addr,
		).Base(err)
	}

	var ip [16]byte
	copy(ip[:], addr.AsSlice())

	if err := bs.XrayIp.Set(ip); err != nil {
		return nil, errors.New(
			"failed to set xray ip from ", addr,
		).Base(err)
	}

	if err := bs.XrayTcp.Set(
		net.HasNetwork(networks, net.Network_TCP),
	); err != nil {
		return nil, errors.New("failed to set xray tcp").Base(err)
	}

	if err := bs.XrayUdp.Set(
		net.HasNetwork(networks, net.Network_UDP),
	); err != nil {
		return nil, errors.New("failed to set xray udp").Base(err)
	}

	if err := bs.XrayMark.Set(Mark); err != nil {
		return nil, errors.New(
			"failed to set xray mark ", Mark,
		).Base(err)
	}

	if err = spec.LoadAndAssign(&s.objs, nil); err != nil {
		return nil, errors.New(
			"failed to load eBPF program (needs CAP_BPF and CAP_NET_ADMIN)",
		).Base(err)
	}

	// Install routes before the program can mark packets.
	if err := rar.add(); err != nil {
		return nil, errors.Combine(err, s.objs.Close())
	}

	l, err := link.AttachTCX(
		link.TCXOptions{
			Interface: index,
			Program:   s.objs.XrayTproxy,
			Attach:    ebpf.AttachTCXIngress,
		},
	)
	if err != nil {
		return nil, errors.New(
			"failed to attach eBPF program (needs Linux 6.6+ for TCX)",
		).Base(
			errors.Combine(
				err, s.objs.Close(), rar.delete(),
			),
		)
	}
	s.link = l
	return s, nil
}

// Attached detects a removed device even when its index has been reused.
func (s *Attachment) Attached(index int) (bool, error) {
	info, err := s.link.Info()
	if err != nil {
		return false, err
	}
	tcx := info.TCX()
	return tcx != nil && int(tcx.Ifindex) == index, nil
}

// Close releases the attachment and routing reference, retrying incomplete cleanup.
func (s *Attachment) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var errs []error
	// Stop marking packets before removing routes.
	if !s.linkClosed {
		if err := s.link.Close(); err != nil {
			errs = append(errs, err)
		} else {
			s.linkClosed = true
		}
	}
	if !s.routesReleased {
		s.routesReleased = true
		if err := rar.delete(); err != nil {
			errs = append(errs, err)
		}
	} else if err := rar.retryCleanup(); err != nil {
		errs = append(errs, err)
	}
	if !s.objsClosed {
		if err := s.objs.Close(); err != nil {
			errs = append(errs, err)
		} else {
			s.objsClosed = true
		}
	}
	return errors.Combine(errs...)
}

var decisionNames = [bpfDecisionDECISION_MAX]string{
	bpfDecisionTO_XRAY_TCP:            "to_xray_tcp",
	bpfDecisionTO_XRAY_UDP:            "to_xray_udp",
	bpfDecisionSKIP_MARKED:            "skip_marked",
	bpfDecisionSKIP_OTHER_MAC:         "skip_other_mac",
	bpfDecisionSKIP_NOT_TCP_UDP:       "skip_not_tcp_udp",
	bpfDecisionSKIP_OTHER_NETWORK:     "skip_other_network",
	bpfDecisionSKIP_FRAGMENT:          "skip_fragment",
	bpfDecisionSKIP_LOCAL_OR_NO_ROUTE: "skip_local_or_no_route",
	bpfDecisionSKIP_TCP_MIDSTREAM:     "skip_tcp_midstream",
	bpfDecisionFAIL_NO_LISTENER:       "fail_no_listener",
	bpfDecisionFAIL_ASSIGN:            "fail_assign",
}

// Decisions sums packet counts across CPUs since Attach.
func (s *Attachment) Decisions() (map[string]uint64, error) {
	d := make(map[string]uint64, len(decisionNames))
	// Lookup sizes the slice to the number of possible CPUs.
	var perCPU []uint64
	for k, name := range decisionNames {
		err := s.objs.XrayDecisions.Lookup(bpfDecision(k), &perCPU)
		if err != nil {
			return nil, errors.New("failed to read ", name).Base(err)
		}
		for _, v := range perCPU {
			d[name] += v
		}
	}
	return d, nil
}
