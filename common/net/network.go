package net

import "strconv"

type Network int32

const (
	Network_Unknown Network = 0
	Network_TCP     Network = 2
	Network_UDP     Network = 3
	Network_UNIX    Network = 4
)

func (x Network) String() string {
	switch x {
	case Network_Unknown:
		return "Unknown"
	case Network_TCP:
		return "TCP"
	case Network_UDP:
		return "UDP"
	case Network_UNIX:
		return "UNIX"
	default:
		return strconv.Itoa(int(x))
	}
}

// NetworkList is a list of Networks.
type NetworkList struct {
	Network []Network `json:"network,omitempty"`
}

func (n Network) SystemString() string {
	switch n {
	case Network_TCP:
		return "tcp"
	case Network_UDP:
		return "udp"
	case Network_UNIX:
		return "unix"
	default:
		return "unknown"
	}
}

// HasNetwork returns true if the network list has a certain network.
func HasNetwork(list []Network, network Network) bool {
	for _, value := range list {
		if value == network {
			return true
		}
	}
	return false
}
