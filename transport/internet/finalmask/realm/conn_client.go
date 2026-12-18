package realm

import (
	"context"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	xerrors "github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type realmClientPacketConn struct {
	net.PacketConn
	peer      *net.UDPAddr
	cleanup   func()
	closeOnce sync.Once
	closeErr  error
}

func (c *realmClientPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.PacketConn.WriteTo(p, c.peer)
}

func (c *realmClientPacketConn) Close() error {
	c.closeOnce.Do(func() {
		if c.cleanup != nil {
			c.cleanup()
		}
		c.closeErr = c.PacketConn.Close()
	})
	return c.closeErr
}

// realmClientUDPConn implements net.Conn and exposes the UDP-specific methods
// queried by quic-go so the punched socket keeps its batched I/O and buffer
// tuning.
type realmClientUDPConn struct {
	*realmClientPacketConn
	udp *net.UDPConn
}

func (c *realmClientUDPConn) Read(b []byte) (int, error) {
	n, _, err := c.PacketConn.ReadFrom(b)
	return n, err
}

func (c *realmClientUDPConn) Write(b []byte) (int, error) {
	return c.WriteTo(b, c.peer)
}

func (c *realmClientUDPConn) RemoteAddr() net.Addr {
	return c.peer
}

func (c *realmClientUDPConn) SyscallConn() (syscall.RawConn, error) {
	return c.udp.SyscallConn()
}

func (c *realmClientUDPConn) SetReadBuffer(bytes int) error {
	return c.udp.SetReadBuffer(bytes)
}

func (c *realmClientUDPConn) SetWriteBuffer(bytes int) error {
	return c.udp.SetWriteBuffer(bytes)
}

func (c *realmClientUDPConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	return c.udp.ReadMsgUDP(b, oob)
}

func (c *realmClientUDPConn) WriteMsgUDP(b, oob []byte, _ *net.UDPAddr) (n, oobn int, err error) {
	return c.udp.WriteMsgUDP(b, oob, c.peer)
}

func NewConnClient(ctx context.Context, config *Config, conn net.PacketConn, dest *xnet.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	if config == nil {
		return nil, fmt.Errorf("realm: config is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	addr, err := ParseAddr(config.Url)
	if err != nil {
		return nil, err
	}
	family, network, err := realmIPMode(config.IpMode)
	if err != nil {
		return nil, fmt.Errorf("realm: %w", err)
	}
	if err := validateRealmDurations(config); err != nil {
		return nil, err
	}
	if dest == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, fmt.Errorf("realm: destination is required")
	}

	var baseConn net.PacketConn
	if dialer != nil && dialer.DialUDPFrom != nil {
		baseConn, _, err = dialer.DialUDPFrom(ctx, *dest, network, uint16(addr.LocalPort))
		if conn != nil {
			_ = conn.Close()
		}
		if err != nil {
			if baseConn != nil {
				_ = baseConn.Close()
			}
			return nil, fmt.Errorf("realm: open UDP socket: %w", err)
		}
	} else {
		if network != "udp" || addr.LocalPort != 0 || conn == nil {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, fmt.Errorf("realm: system dialer does not support UDP socket binding")
		}
		baseConn = conn
	}
	if baseConn == nil {
		return nil, fmt.Errorf("realm: UDP socket is nil")
	}
	success := false
	defer func() {
		if !success {
			_ = baseConn.Close()
		}
	}()
	xerrors.LogDebug(ctx, "[realm] client UDP socket opened: realm=", addr.RealmID, " local=", baseConn.LocalAddr())

	var mapper *PortMapper
	if config.PortMapping != nil && config.PortMapping.Enabled {
		localPort := 0
		if localAddr, ok := baseConn.LocalAddr().(*net.UDPAddr); ok {
			localPort = localAddr.Port
		}
		mapper = newRealmPortMapper(ctx, addr.RealmID, localPort, config.PortMapping)
		if mapper != nil {
			defer func() {
				if !success {
					_ = mapper.Close()
				}
			}()
		}
	}

	stunServers := realmSTUNServers(addr, config.StunServers)
	xerrors.LogDebug(ctx, "[realm] client STUN discovery started: realm=", addr.RealmID, " servers=", stunServers)
	stunStart := time.Now()
	localAddrs, err := Discover(ctx, baseConn, STUNConfig{
		Servers: stunServers,
		Timeout: time.Duration(config.StunTimeout),
		Family:  family,
	})
	if err != nil {
		return nil, fmt.Errorf("realm: STUN discovery: %w", err)
	}
	xerrors.LogDebug(ctx, "[realm] client STUN discovery completed: realm=", addr.RealmID,
		" addresses=", addrPortStrings(localAddrs), " duration=", formatLogDuration(time.Since(stunStart)))
	if mapper != nil {
		localAddrs = mergeMappedAddr(localAddrs, mapper.ExternalAddr())
	}

	meta, err := NewPunchMetadata()
	if err != nil {
		return nil, fmt.Errorf("realm: generate punch metadata: %w", err)
	}
	attempt := shortAttempt(meta.Nonce)
	httpClient := config.realmHTTPClient()
	client, err := NewClientFromAddr(addr, httpClient)
	if err != nil {
		return nil, fmt.Errorf("realm: create rendezvous client: %w", err)
	}
	xerrors.LogDebug(ctx, "[realm] client connect request started: realm=", addr.RealmID,
		" attempt=", attempt, " addresses=", addrPortStrings(localAddrs))
	connectStart := time.Now()
	connectResp, err := client.Connect(ctx, addr.RealmID, ConnectRequest{
		Addresses:     addrPortStrings(localAddrs),
		PunchMetadata: meta,
	})
	if err != nil {
		return nil, fmt.Errorf("realm: connect: %w", err)
	}
	xerrors.LogDebug(ctx, "[realm] client connect response received: realm=", addr.RealmID,
		" attempt=", attempt, " serverAddresses=", connectResp.Addresses,
		" duration=", formatLogDuration(time.Since(connectStart)))
	peerAddrs, err := parseAddrPorts(connectResp.Addresses)
	if err != nil {
		return nil, fmt.Errorf("realm: parse connect addresses: %w", err)
	}
	xerrors.LogDebug(ctx, "[realm] client punch started: realm=", addr.RealmID,
		" attempt=", attempt, " candidates=", connectResp.Addresses)
	punchStart := time.Now()
	result, err := Punch(ctx, baseConn, localAddrs, peerAddrs, connectResp.PunchMetadata, PunchConfig{
		Timeout: time.Duration(config.PunchTimeout),
		Family:  family,
	})
	if err != nil {
		return nil, fmt.Errorf("realm: punch: %w", err)
	}
	xerrors.LogDebug(ctx, "[realm] client punch completed: realm=", addr.RealmID,
		" attempt=", attempt, " peer=", result.PeerAddr,
		" packet=", punchPacketTypeString(result.Packet.Type),
		" duration=", formatLogDuration(time.Since(punchStart)))

	var cleanup func()
	if mapper != nil {
		parent := context.Background()
		if dialer != nil && dialer.Owner() != nil {
			parent = dialer.Owner()
		}
		mapCtx, mapCancel := context.WithCancel(parent)
		go realmPortMapLoop(mapCtx, addr.RealmID, mapper)
		cleanup = mapCancel
	}
	xerrors.LogDebug(ctx, "[realm] client handing socket to transport: realm=", addr.RealmID, " peer=", result.PeerAddr)
	success = true
	wrapped := &realmClientPacketConn{
		PacketConn: baseConn,
		peer:       udpAddrFromAddrPort(result.PeerAddr),
		cleanup:    cleanup,
	}
	if udp, ok := baseConn.(*net.UDPConn); ok {
		return &realmClientUDPConn{realmClientPacketConn: wrapped, udp: udp}, nil
	}
	return wrapped, nil
}
