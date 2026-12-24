//go:build openbsd

package internet

import (
	"encoding/binary"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/sys/unix"
)

func applyOutboundSocketOptions(network string, address string, fd uintptr, config *SocketConfig) error {
	return nil
}

func applyInboundSocketOptions(network string, fd uintptr, config *SocketConfig) error {
	if config.ReceiveOriginalDestAddress && isUDPSocket(network) {
		// Only the options matching the socket's address family are accepted,
		// so one of the two pairs succeeding is enough.
		err6 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		if err6 == nil {
			err6 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVDSTPORT, 1)
		}
		err4 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVDSTADDR, 1)
		if err4 == nil {
			err4 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVDSTPORT, 1)
		}
		if err4 != nil && err6 != nil {
			return errors.New("failed to enable receiving the original destination").Base(err4)
		}
	}
	return nil
}

func setReuseAddr(fd uintptr) error {
	return nil
}

func setReusePort(fd uintptr) error {
	return nil
}

func GetOriginalDestination(conn stat.Connection) (net.Destination, error) {
	return net.Destination{}, nil
}

func retrieveOriginalDestFromControlMessages(msgs []unix.SocketControlMessage) net.Destination {
	var ip []byte
	var port uint16
	var haveAddress bool
	var havePort bool

	for _, msg := range msgs {
		switch msg.Header.Level {
		case unix.IPPROTO_IP:
			switch msg.Header.Type {
			case unix.IP_RECVDSTADDR:
				if len(msg.Data) < 4 {
					continue
				}
				ip = append(ip[:0], msg.Data[:4]...)
				haveAddress = true
			case unix.IP_RECVDSTPORT:
				if len(msg.Data) < 2 {
					continue
				}
				port = binary.BigEndian.Uint16(msg.Data[:2])
				havePort = true
			}
		case unix.IPPROTO_IPV6:
			switch msg.Header.Type {
			case unix.IPV6_PKTINFO:
				// struct in6_pktinfo: the destination address is followed by
				// the interface index.
				if len(msg.Data) < 16 {
					continue
				}
				ip = append(ip[:0], msg.Data[:16]...)
				haveAddress = true
			case unix.IPV6_RECVDSTPORT:
				if len(msg.Data) < 2 {
					continue
				}
				port = binary.BigEndian.Uint16(msg.Data[:2])
				havePort = true
			}
		}
	}

	if !haveAddress || !havePort || port == 0 {
		return net.Destination{}
	}

	return net.UDPDestination(net.IPAddress(ip), net.Port(port))
}

func RetrieveOriginalDest(oob []byte) net.Destination {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return net.Destination{}
	}
	return retrieveOriginalDestFromControlMessages(msgs)
}

func ReadUDPMsg(conn *net.UDPConn, payload []byte, oob []byte) (int, int, int, *net.UDPAddr, error) {
	return conn.ReadMsgUDP(payload, oob)
}
