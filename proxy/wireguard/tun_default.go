//go:build !linux

package wireguard

import (
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

func createKernelTun([]netip.Addr, []netip.Addr, int, string) (tdev tun.Device, tnet *Net, err error) {
	return nil, nil, errors.New("not implemented")
}

func KernelTunSupported() (bool, error) {
	return false, nil
}
