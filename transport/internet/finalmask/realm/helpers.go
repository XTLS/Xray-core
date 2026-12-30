package realm

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	xerrors "github.com/xtls/xray-core/common/errors"
)

var defaultRealmSTUNServers = []string{
	"stun.nextcloud.com:3478",
	"stun.sip.us:3478",
	"global.stun.twilio.com:3478",
}

func realmSTUNServers(addr *Addr, configured []string) []string {
	if stunServers := addr.Params["stun"]; len(stunServers) > 0 {
		return append([]string(nil), stunServers...)
	}
	if len(configured) > 0 {
		return append([]string(nil), configured...)
	}
	return append([]string(nil), defaultRealmSTUNServers...)
}

func newRealmPortMapper(ctx context.Context, realmID string, localPort int, config *PortMapping) *PortMapper {
	if config == nil || !config.Enabled {
		return nil
	}
	xerrors.LogDebug(ctx, "[realm] port mapping started: realm=", realmID, " port=", localPort)
	start := time.Now()
	mapper, err := NewPortMapper(ctx, localPort, PortMapConfig{
		Timeout:  time.Duration(config.Timeout),
		Lifetime: time.Duration(config.Lifetime),
	})
	if err != nil {
		xerrors.LogWarning(ctx, "[realm] port mapping failed; continuing without it: realm=", realmID, " err=", err)
		return nil
	}
	xerrors.LogDebug(ctx, "[realm] port mapping added: realm=", realmID, " gateway=", mapper.GatewayType(),
		" port=", localPort, " external=", mapper.ExternalAddr(), " duration=", formatLogDuration(time.Since(start)))
	return mapper
}

func realmPortMapLoop(ctx context.Context, realmID string, mapper *PortMapper) {
	defer func() {
		if err := mapper.Close(); err != nil {
			xerrors.LogDebug(ctx, "[realm] port mapping removal failed: realm=", realmID, " err=", err)
		} else {
			xerrors.LogDebug(ctx, "[realm] port mapping removed: realm=", realmID)
		}
	}()
	interval := mapper.Lifetime() / 2
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			changed, err := mapper.Renew(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if !failing {
					xerrors.LogWarning(ctx, "[realm] port mapping renewal failed: realm=", realmID, " err=", err)
					failing = true
				}
				continue
			}
			if failing {
				xerrors.LogInfo(ctx, "[realm] port mapping recovered: realm=", realmID, " external=", mapper.ExternalAddr())
				failing = false
			}
			xerrors.LogDebug(ctx, "[realm] port mapping renewed: realm=", realmID,
				" external=", mapper.ExternalAddr(), " changed=", changed)
		}
	}
}

func mergeMappedAddr(addrs []netip.AddrPort, addr netip.AddrPort) []netip.AddrPort {
	if !addr.IsValid() {
		return addrs
	}
	out := append([]netip.AddrPort(nil), addrs...)
	i, found := slices.BinarySearchFunc(out, addr, func(a, b netip.AddrPort) int {
		return strings.Compare(a.String(), b.String())
	})
	if found {
		return out
	}
	return slices.Insert(out, i, addr)
}

func addrPortStrings(addrs []netip.AddrPort) []string {
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, addr.String())
	}
	return out
}

func parseAddrPorts(addrs []string) ([]netip.AddrPort, error) {
	out := make([]netip.AddrPort, 0, len(addrs))
	for _, s := range addrs {
		addr, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	return out, nil
}

func shortAttempt(nonce string) string {
	if len(nonce) <= 8 {
		return nonce
	}
	return nonce[:8]
}

func punchPacketTypeString(t PunchPacketType) string {
	switch t {
	case PunchPacketHello:
		return "hello"
	case PunchPacketAck:
		return "ack"
	default:
		return "unknown"
	}
}

func formatLogDuration(d time.Duration) string {
	return d.Round(time.Millisecond).String()
}

func sessionTTLDuration(ttl int) time.Duration {
	if ttl <= 0 {
		return time.Minute
	}
	return time.Duration(ttl) * time.Second
}

func isRealmSessionInvalid(err error) bool {
	var statusErr *StatusError
	if !stderrors.As(err, &statusErr) {
		return false
	}
	return statusErr.StatusCode == http.StatusUnauthorized || statusErr.StatusCode == http.StatusNotFound
}

func isRealmRegisterFatal(err error) bool {
	var statusErr *StatusError
	if !stderrors.As(err, &statusErr) {
		return false
	}
	return statusErr.StatusCode == http.StatusBadRequest
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func validateRealmDurations(config *Config) error {
	if config.StunTimeout < 0 {
		return fmt.Errorf("realm: stunTimeout must not be negative")
	}
	if config.PunchTimeout < 0 {
		return fmt.Errorf("realm: punchTimeout must not be negative")
	}
	if config.HeartbeatInterval < 0 {
		return fmt.Errorf("realm: heartbeatInterval must not be negative")
	}
	if pm := config.PortMapping; pm != nil {
		if pm.Timeout < 0 {
			return fmt.Errorf("realm: portMapping.timeout must not be negative")
		}
		if pm.Lifetime < 0 {
			return fmt.Errorf("realm: portMapping.lifetime must not be negative")
		}
	}
	return nil
}
