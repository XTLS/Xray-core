package tlsspoof

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"

	"fmt"
)

const (
	defaultTTL        uint8  = 64
	defaultWindowSize uint16 = 0xFFFF
	tcpHeaderLen             = TCPMinimumSize

	tcpOptionMD5Signature       = 19
	tcpOptionMD5SignatureLength = 18
	tcpTimestampBackdate        = 3600000
)

type spoofPacketInfo struct {
	seqNum  uint32
	ackNum  uint32
	corrupt bool
	options []byte
}

// ipHeaderInfo is what we copy into the fake's IP header, zero value is ok (default TTL, random id)
type ipHeaderInfo struct {
	ttl uint8  // IPv4 TTL / IPv6 hop limit; 0 => defaultTTL
	id  uint16 // IPv4 identification; 0 => random non-zero
	tos uint8  // IPv4 TOS / IPv6 traffic class
	df  bool   // IPv4 Don't-Fragment
}

func randomIPID() uint16 {
	return uint16(1 + rand.IntN(0xFFFF))
}

func buildTCPSegment(
	src netip.AddrPort,
	dst netip.AddrPort,
	packetInfo spoofPacketInfo,
	ipInfo ipHeaderInfo,
	payload []byte,
) []byte {
	if src.Addr().Is4() != dst.Addr().Is4() {
		panic("tlsspoof: mixed IPv4/IPv6 address family")
	}
	ttl := ipInfo.ttl
	if ttl == 0 {
		ttl = defaultTTL
	}
	var (
		frame       []byte
		ipHeaderLen int
	)
	ipPayloadLen := tcpHeaderLen + len(packetInfo.options) + len(payload)
	if src.Addr().Is4() {
		ipHeaderLen = IPv4MinimumSize
		frame = make([]byte, ipHeaderLen+ipPayloadLen)
		ip := IPv4(frame[:ipHeaderLen])
		id := ipInfo.id
		if id == 0 {
			id = randomIPID()
		}
		ip.Encode(uint16(len(frame)), id, ttl, ipInfo.tos, TCPProtocolNumber, ipInfo.df, src.Addr(), dst.Addr())
	} else {
		ipHeaderLen = IPv6MinimumSize
		frame = make([]byte, ipHeaderLen+ipPayloadLen)
		ip := IPv6(frame[:ipHeaderLen])
		ip.Encode(uint16(ipPayloadLen), TCPProtocolNumber, ttl, ipInfo.tos, src.Addr(), dst.Addr())
	}
	encodeTCP(frame, ipHeaderLen, src, dst, packetInfo, payload)
	return frame
}

func encodeTCP(frame []byte, ipHeaderLen int, src, dst netip.AddrPort, packetInfo spoofPacketInfo, payload []byte) {
	tcp := TCP(frame[ipHeaderLen:])
	copy(frame[ipHeaderLen+tcpHeaderLen:], packetInfo.options)
	optionsLen := len(packetInfo.options)
	copy(frame[ipHeaderLen+tcpHeaderLen+optionsLen:], payload)
	tcp.Encode(src.Port(), dst.Port(), packetInfo.seqNum, packetInfo.ackNum, uint8(tcpHeaderLen+optionsLen), TCPFlagAck|TCPFlagPsh, defaultWindowSize)
	applyTCPChecksum(tcp, src.Addr(), dst.Addr(), payload, packetInfo.corrupt)
}

func buildSpoofFrame(method Method, src, dst netip.AddrPort, sendNext, receiveNext, timestamp uint32, ipInfo ipHeaderInfo, tcpOptions, payload []byte) ([]byte, error) {
	packetInfo, err := resolveSpoofPacketInfo(method, sendNext, receiveNext, timestamp, tcpOptions, payload)
	if err != nil {
		return nil, err
	}
	return buildTCPSegment(src, dst, packetInfo, ipInfo, payload), nil
}

// buildSpoofTCPSegment returns a TCP segment without an IP header, for
// platforms where the kernel synthesises the IP header (darwin IPv6).
func buildSpoofTCPSegment(method Method, src, dst netip.AddrPort, sendNext, receiveNext, timestamp uint32, payload []byte) ([]byte, error) {
	packetInfo, err := resolveSpoofPacketInfo(method, sendNext, receiveNext, timestamp, nil, payload)
	if err != nil {
		return nil, err
	}
	segment := make([]byte, tcpHeaderLen+len(packetInfo.options)+len(payload))
	encodeTCP(segment, 0, src, dst, packetInfo, payload)
	return segment, nil
}

func resolveSpoofPacketInfo(method Method, sendNext, receiveNext, timestamp uint32, tcpOptions, payload []byte) (spoofPacketInfo, error) {
	packetInfo := spoofPacketInfo{seqNum: sendNext, ackNum: receiveNext}
	switch method {
	case MethodWrongSequence:
		packetInfo.seqNum = sendNext - uint32(len(payload))
	case MethodWrongChecksum:
		packetInfo.corrupt = true
	case MethodWrongAcknowledgment:
		packetInfo.ackNum = receiveNext - uint32(defaultWindowSize/2)
	case MethodWrongMD5Sig:
		packetInfo.options = buildMD5SignatureOptions()
	case MethodWrongTimestamp:
		packetInfo.options = buildWrongTimestampOptions(timestamp, tcpOptions)
	default:
		return packetInfo, fmt.Errorf("tls_spoof: unknown method %v", method)
	}
	return packetInfo, nil
}

func buildMD5SignatureOptions() []byte {
	options := make([]byte, tcpOptionMD5SignatureLength+2)
	options[0] = tcpOptionMD5Signature
	options[1] = tcpOptionMD5SignatureLength
	return options
}

func buildWrongTimestampOptions(timestamp uint32, tcpOptions []byte) []byte {
	spoofedTimestamp := timestamp
	if spoofedTimestamp > tcpTimestampBackdate {
		spoofedTimestamp -= tcpTimestampBackdate
	} else {
		spoofedTimestamp = 0
	}
	if rewriteTCPOptionTimestamp(tcpOptions, spoofedTimestamp) {
		return tcpOptions
	}
	options := make([]byte, TCPOptionTSLength+2)
	EncodeTSOption(spoofedTimestamp, 0, options)
	return options
}

// rewriteTCPOptionTimestamp finds the TS option in tcpOptions and writes
// timestamp into its TSVal field in place. The caller must own tcpOptions
// (parseTCPPacket already returns a private copy on Windows).
func rewriteTCPOptionTimestamp(tcpOptions []byte, timestamp uint32) bool {
	for i := 0; i < len(tcpOptions); {
		switch tcpOptions[i] {
		case TCPOptionEOL:
			return false
		case TCPOptionNOP:
			i++
			continue
		}
		if i+1 >= len(tcpOptions) {
			return false
		}
		optionLen := int(tcpOptions[i+1])
		if optionLen < 2 || i+optionLen > len(tcpOptions) {
			return false
		}
		if tcpOptions[i] == TCPOptionTS && optionLen == TCPOptionTSLength {
			binary.BigEndian.PutUint32(tcpOptions[i+2:], timestamp)
			return true
		}
		i += optionLen
	}
	return false
}

func parseInboundTCP(pkt []byte, isV6 bool) (seq, ack uint32, flags uint8, payloadLen int, ok bool) {
	if isV6 {
		if len(pkt) < IPv6MinimumSize+TCPMinimumSize {
			return 0, 0, 0, 0, false
		}
		ip := IPv6(pkt)
		if ip.TransportProtocol() != TCPProtocolNumber {
			return 0, 0, 0, 0, false
		}
		tcp := TCP(pkt[IPv6MinimumSize:])
		tcpHdr := int(tcp.DataOffset())
		if tcpHdr < TCPMinimumSize || IPv6MinimumSize+tcpHdr > len(pkt) {
			return 0, 0, 0, 0, false
		}
		total := IPv6MinimumSize + int(ip.PayloadLength())
		if total == IPv6MinimumSize || total > len(pkt) {
			total = len(pkt)
		}
		if total < IPv6MinimumSize+tcpHdr {
			return 0, 0, 0, 0, false
		}
		return tcp.SequenceNumber(), tcp.AckNumber(), tcp.Flags(), total - IPv6MinimumSize - tcpHdr, true
	}
	if len(pkt) < IPv4MinimumSize+TCPMinimumSize {
		return 0, 0, 0, 0, false
	}
	ip := IPv4(pkt)
	if ip.Protocol() != TCPProtocolNumber {
		return 0, 0, 0, 0, false
	}
	ihl := int(ip.HeaderLength())
	if ihl < IPv4MinimumSize || ihl+TCPMinimumSize > len(pkt) {
		return 0, 0, 0, 0, false
	}
	tcp := TCP(pkt[ihl:])
	tcpHdr := int(tcp.DataOffset())
	if tcpHdr < TCPMinimumSize || ihl+tcpHdr > len(pkt) {
		return 0, 0, 0, 0, false
	}
	total := int(ip.TotalLength())
	if total == 0 || total > len(pkt) {
		total = len(pkt)
	}
	if total < ihl+tcpHdr {
		return 0, 0, 0, 0, false
	}
	return tcp.SequenceNumber(), tcp.AckNumber(), tcp.Flags(), total - ihl - tcpHdr, true
}

// raw socket gets every inbound tcp packet on the host, not only ours
func inboundTCPMatchesFlow(pkt []byte, isV6 bool, server, client netip.AddrPort) bool {
	if isV6 {
		if len(pkt) < IPv6MinimumSize+TCPMinimumSize {
			return false
		}
		ip := IPv6(pkt)
		if ip.TransportProtocol() != TCPProtocolNumber {
			return false
		}
		srcAddr := netip.AddrFrom16([16]byte(pkt[8:24])).Unmap()
		dstAddr := netip.AddrFrom16([16]byte(pkt[24:40])).Unmap()
		tcp := TCP(pkt[IPv6MinimumSize:])
		return srcAddr == server.Addr() && dstAddr == client.Addr() &&
			tcp.SourcePort() == server.Port() && tcp.DestinationPort() == client.Port()
	}
	if len(pkt) < IPv4MinimumSize+TCPMinimumSize {
		return false
	}
	ip := IPv4(pkt)
	if ip.Protocol() != TCPProtocolNumber {
		return false
	}
	ihl := int(ip.HeaderLength())
	if ihl < IPv4MinimumSize || ihl+TCPMinimumSize > len(pkt) {
		return false
	}
	srcAddr := netip.AddrFrom4([4]byte(pkt[12:16]))
	dstAddr := netip.AddrFrom4([4]byte(pkt[16:20]))
	tcp := TCP(pkt[ihl:])
	return srcAddr == server.Addr() && dstAddr == client.Addr() &&
		tcp.SourcePort() == server.Port() && tcp.DestinationPort() == client.Port()
}

// matchInboundDupAck: server answers the out of window fake with a pure ack,
// seq == our receiveNext and ack == our sendNext
func matchInboundDupAck(pkt []byte, isV6 bool, expectedSeq, expectedAck uint32) bool {
	seq, ack, flags, payloadLen, ok := parseInboundTCP(pkt, isV6)
	if !ok || payloadLen != 0 {
		return false
	}
	if flags&(TCPFlagSyn|TCPFlagRst|TCPFlagFin) != 0 {
		return false
	}
	if flags&TCPFlagAck == 0 {
		return false
	}
	return seq == expectedSeq && ack == expectedAck
}

func applyTCPChecksum(tcp TCP, srcAddr, dstAddr netip.Addr, payload []byte, corrupt bool) {
	tcpLen := int(tcp.DataOffset()) + len(payload)
	pseudo := PseudoHeaderChecksum(TCPProtocolNumber, srcAddr.AsSlice(), dstAddr.AsSlice(), uint16(tcpLen))
	payloadChecksum := Checksum(payload, 0)
	tcpChecksum := ^tcp.CalculateChecksum(CombineChecksum(pseudo, payloadChecksum))
	if corrupt {
		tcpChecksum ^= 0xFFFF
	}
	tcp.SetChecksum(tcpChecksum)
}
