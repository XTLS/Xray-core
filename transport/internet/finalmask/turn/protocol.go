package turn

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"

	"github.com/pion/stun/v3"
	"github.com/xtls/xray-core/common/errors"
)

const (
	transportUDP = 17

	channelMin = 0x4000
	channelMax = 0x7FFF

	maxPacketSize = 65507 - 64
)

type attrSetter func(*stun.Message) error

func (f attrSetter) AddTo(m *stun.Message) error { return f(m) }

func u32Attr(t stun.AttrType, v uint32) stun.Setter {
	return attrSetter(func(m *stun.Message) error {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		m.Add(t, b[:])
		return nil
	})
}

func peerAttr(ip net.IP, port int) stun.Setter {
	return attrSetter(func(m *stun.Message) error {
		return stun.XORMappedAddress{IP: ip, Port: port}.AddToAs(m, stun.AttrXORPeerAddress)
	})
}

func dataAttr(p []byte) stun.Setter {
	return attrSetter(func(m *stun.Message) error {
		m.Add(stun.AttrData, p)
		return nil
	})
}

func lifetimeAttr(secs uint32) stun.Setter {
	return u32Attr(stun.AttrLifetime, secs)
}

func channelAttr(ch uint16) stun.Setter {
	return u32Attr(stun.AttrChannelNumber, uint32(ch)<<16)
}

func requestedTransport() stun.Setter {
	return u32Attr(stun.AttrRequestedTransport, transportUDP<<24)
}

func parsePeer(m *stun.Message) (*net.UDPAddr, bool) {
	var a stun.XORMappedAddress
	if err := a.GetFromAs(m, stun.AttrXORPeerAddress); err != nil || a.IP == nil {
		return nil, false
	}
	return &net.UDPAddr{IP: a.IP, Port: a.Port}, true
}

func parseRelayed(m *stun.Message) (*net.UDPAddr, bool) {
	var a stun.XORMappedAddress
	if err := a.GetFromAs(m, stun.AttrXORRelayedAddress); err != nil || a.IP == nil {
		return nil, false
	}
	return &net.UDPAddr{IP: a.IP, Port: a.Port}, true
}

func parseLifetime(m *stun.Message) (uint32, bool) {
	v, err := m.Get(stun.AttrLifetime)
	if err != nil || len(v) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v), true
}

func errorCode(m *stun.Message) (stun.ErrorCode, string) {
	var e stun.ErrorCodeAttribute
	if err := e.GetFrom(m); err != nil {
		return 0, m.Type.String()
	}
	return e.Code, string(e.Reason)
}

func responseError(op string, m *stun.Message) error {
	code, reason := errorCode(m)
	return errors.New("turn: ", op, " rejected: ", int(code), " ", reason)
}

func isChannelData(b []byte) bool {
	return len(b) >= 4 && b[0]&0xC0 == 0x40
}

func parseChannel(b []byte) (uint16, []byte, bool) {
	if len(b) < 4 {
		return 0, nil, false
	}
	ch := binary.BigEndian.Uint16(b[0:2])
	if ch < channelMin || ch > channelMax {
		return 0, nil, false
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if 4+n > len(b) {
		return 0, nil, false
	}
	return ch, b[4 : 4+n], true
}

func encodeChannel(ch uint16, payload []byte) []byte {
	n := 4 + len(payload)
	pad := (4 - n&3) & 3
	b := make([]byte, n+pad)
	binary.BigEndian.PutUint16(b[0:2], ch)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(payload)))
	copy(b[4:], payload)
	return b
}

// ParseServer normalizes a TURN server address, dropping the "turn:" URI scheme
// and defaulting the port to 3478.
func ParseServer(s string) (string, error) {
	v := strings.TrimSpace(s)
	if v == "" {
		return "", errors.New("empty server")
	}
	low := strings.ToLower(v)
	switch {
	case strings.HasPrefix(low, "turns:"):
		return "", errors.New("TURN over TLS is not supported")
	case strings.HasPrefix(low, "stun:"), strings.HasPrefix(low, "stuns:"):
		return "", errors.New("a STUN server cannot allocate a relay")
	case strings.HasPrefix(low, "turn://"):
		v = v[len("turn://"):]
	case strings.HasPrefix(low, "turn:"):
		v = v[len("turn:"):]
	case strings.Contains(low, "://"):
		return "", errors.New("unsupported scheme")
	}
	if i := strings.IndexByte(v, '?'); i >= 0 {
		for _, kv := range strings.Split(v[i+1:], "&") {
			k, val, ok := strings.Cut(kv, "=")
			if ok && k == "transport" && !strings.EqualFold(val, "udp") {
				return "", errors.New(`only "transport=udp" is supported`)
			}
		}
		v = v[:i]
	}
	if strings.ContainsAny(v, "/@") {
		return "", errors.New("unexpected server address")
	}
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		host, port = v, "3478"
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if host == "" {
		return "", errors.New("empty server host")
	}
	if ip := net.ParseIP(host); ip == nil && strings.Contains(host, ":") {
		return "", errors.New("invalid server address: ", host)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return "", errors.New("invalid server port: ", port)
	}
	return net.JoinHostPort(host, strconv.Itoa(p)), nil
}
