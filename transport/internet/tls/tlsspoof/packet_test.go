package tlsspoof

import (
	"net/netip"
	"testing"
)

func buildTestIPv4TCP(src, dst netip.AddrPort, seq, ack uint32, flags uint8, payloadLen int) []byte {
	pkt := make([]byte, IPv4MinimumSize+TCPMinimumSize+payloadLen)
	ip := IPv4(pkt[:IPv4MinimumSize])
	ip.Encode(uint16(len(pkt)), 0x1234, 64, 0, TCPProtocolNumber, true, src.Addr(), dst.Addr())
	tcp := TCP(pkt[IPv4MinimumSize:])
	tcp.Encode(src.Port(), dst.Port(), seq, ack, TCPMinimumSize, flags, 0xFFFF)
	return pkt
}

func TestMatchInboundDupAck(t *testing.T) {
	server := netip.MustParseAddrPort("203.0.113.5:443")
	client := netip.MustParseAddrPort("198.51.100.9:50000")
	const rcvNext, sndNext = 1000, 2000

	dup := buildTestIPv4TCP(server, client, rcvNext, sndNext, TCPFlagAck, 0)
	if !matchInboundDupAck(dup, false, rcvNext, sndNext) {
		t.Fatal("expected the duplicate ACK to match")
	}

	cases := []struct {
		name string
		pkt  []byte
	}{
		{"wrong seq", buildTestIPv4TCP(server, client, rcvNext+1, sndNext, TCPFlagAck, 0)},
		{"wrong ack", buildTestIPv4TCP(server, client, rcvNext, sndNext+1, TCPFlagAck, 0)},
		{"has payload", buildTestIPv4TCP(server, client, rcvNext, sndNext, TCPFlagAck, 4)},
		{"no ack flag", buildTestIPv4TCP(server, client, rcvNext, sndNext, TCPFlagPsh, 0)},
		{"has syn", buildTestIPv4TCP(server, client, rcvNext, sndNext, TCPFlagAck|TCPFlagSyn, 0)},
		{"has rst", buildTestIPv4TCP(server, client, rcvNext, sndNext, TCPFlagAck|TCPFlagRst, 0)},
		{"has fin", buildTestIPv4TCP(server, client, rcvNext, sndNext, TCPFlagAck|TCPFlagFin, 0)},
		{"truncated", buildTestIPv4TCP(server, client, rcvNext, sndNext, TCPFlagAck, 0)[:10]},
	}
	for _, tc := range cases {
		if matchInboundDupAck(tc.pkt, false, rcvNext, sndNext) {
			t.Errorf("%s: expected no match", tc.name)
		}
	}
}

func TestInboundTCPMatchesFlow(t *testing.T) {
	server := netip.MustParseAddrPort("203.0.113.5:443")
	client := netip.MustParseAddrPort("198.51.100.9:50000")
	other := netip.MustParseAddrPort("192.0.2.1:443")

	pkt := buildTestIPv4TCP(server, client, 1, 1, TCPFlagAck, 0)
	if !inboundTCPMatchesFlow(pkt, false, server, client) {
		t.Fatal("expected the packet to match its own flow")
	}
	if inboundTCPMatchesFlow(pkt, false, other, client) {
		t.Fatal("did not expect a match for a different server address")
	}
}

func TestBuildTCPSegmentRealisticIPHeader(t *testing.T) {
	src := netip.MustParseAddrPort("198.51.100.9:50000")
	dst := netip.MustParseAddrPort("203.0.113.5:443")
	info := ipHeaderInfo{ttl: 55, id: 0xABCD, tos: 0x10, df: true}

	frame, err := buildSpoofFrame(MethodWrongSequence, src, dst, 2000, 1000, 0, info, nil, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	ip := IPv4(frame)
	if ip.TTL() != 55 {
		t.Errorf("TTL = %d, want 55", ip.TTL())
	}
	if ip.Identification() != 0xABCD {
		t.Errorf("ID = 0x%04x, want 0xABCD", ip.Identification())
	}
	if ip.TOS() != 0x10 {
		t.Errorf("TOS = 0x%02x, want 0x10", ip.TOS())
	}
	if !ip.DontFragment() {
		t.Error("expected DF bit to be set")
	}
	// valid ip checksum sums to zero
	if Checksum(frame[:IPv4MinimumSize], 0) != 0xFFFF {
		t.Error("IP header checksum is invalid")
	}
}

func TestBuildTCPSegmentDefaultsTTLAndID(t *testing.T) {
	src := netip.MustParseAddrPort("198.51.100.9:50000")
	dst := netip.MustParseAddrPort("203.0.113.5:443")

	frame, err := buildSpoofFrame(MethodWrongSequence, src, dst, 2000, 1000, 0, ipHeaderInfo{}, nil, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	ip := IPv4(frame)
	if ip.TTL() != defaultTTL {
		t.Errorf("TTL = %d, want default %d", ip.TTL(), defaultTTL)
	}
	if ip.Identification() == 0 {
		t.Error("expected a non-zero randomised IP identification")
	}
}

func TestBuildTCPSegmentIPv6TrafficClassHopLimit(t *testing.T) {
	src := netip.MustParseAddrPort("[2001:db8::9]:50000")
	dst := netip.MustParseAddrPort("[2001:db8::5]:443")
	info := ipHeaderInfo{ttl: 40, tos: 0x20}

	frame, err := buildSpoofFrame(MethodWrongSequence, src, dst, 2000, 1000, 0, info, nil, []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	ip := IPv6(frame)
	if ip.HopLimit() != 40 {
		t.Errorf("hop limit = %d, want 40", ip.HopLimit())
	}
	if ip.TrafficClass() != 0x20 {
		t.Errorf("traffic class = 0x%02x, want 0x20", ip.TrafficClass())
	}
}
