package encoding

import (
	"encoding/binary"
	"encoding/hex"
	mrand "math/rand/v2"
	"slices"

	"github.com/apernet/quic-go/quicvarint"
	"github.com/xtls/xray-core/common"
)

// The TLS messages of the handshake with the QUIC look (section 8.2).

const (
	tlsClientHello = 1
	tlsServerHello = 2

	extServerName        = 0
	extSupportedGroups   = 10
	extSignatures        = 13
	extALPN              = 16
	extCompressCert      = 27
	extPreSharedKey      = 41
	extSupportedVersions = 43
	extPSKModes          = 45
	extKeyShare          = 51
	extQUICParameters    = 57
	extALPS              = 0x44cd
	extTrustAnchors      = 0xca34
	extECH               = 0xfe0d

	groupX25519   = 0x001d
	groupMLKEM768 = 0x11ec // X25519MLKEM768
)

// echSizes are the possible sizes of the ECH payload if a browser sends a placeholder (GREASE ECH).
var echSizes = [...]int{144, 176, 208, 240}

// chromeTrustAnchors is the content of Chrome's trust anchors extension. The list is the one that
// github.com/apernet/quic-go has for its imitation of Chrome, which the Hysteria transport uses.
var chromeTrustAnchors = func() []byte {
	var b []byte
	add := func(prefix string, last ...byte) {
		for _, l := range last {
			id := append(common.Must2(hex.DecodeString(prefix)), l)
			b = append(append(b, byte(len(id))), id...)
		}
	}
	add("82df1302", 0x01, 0x06, 0x0d, 0x0e, 0x0f, 0x12, 0x13, 0x14)
	add("839a648c9b2d01", 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x12, 0x13)
	add("d67909", 0x01, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0a, 0x0b, 0x0c, 0x0d, 0x0f)
	return b
}()

func prefixed8(b []byte) []byte { return append([]byte{byte(len(b))}, b...) }
func prefixed16(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

func uint16s(values ...uint16) (b []byte) {
	for _, v := range values {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}

type extension struct {
	kind uint16
	body []byte
}

// buildClientHello returns the ClientHello of Chrome for QUIC, with the given key shares and ECH payload.
func buildClientHello(serverName string, hybrid, x25519, enc, payload []byte) []byte {
	h3 := prefixed16(prefixed8([]byte("h3")))
	ech := append([]byte{0}, uint16s(1, 1)...) // outer ClientHello; HKDF-SHA256, AES-128-GCM
	ech = append(append(ech, byte(mrand.IntN(256))), prefixed16(enc)...)
	ech = append(ech, prefixed16(payload)...)
	extensions := []extension{
		{extServerName, prefixed16(append([]byte{0}, prefixed16([]byte(serverName))...))},
		{extSupportedGroups, prefixed16(uint16s(groupMLKEM768, groupX25519, 0x0017, 0x0018))},
		{extSignatures, prefixed16(uint16s(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201))},
		{extALPN, h3},
		{extCompressCert, prefixed8(uint16s(2))}, // Brotli
		{extSupportedVersions, prefixed8(uint16s(0x0304))},
		{extPSKModes, prefixed8([]byte{1})},
		{extKeyShare, prefixed16(slices.Concat(
			uint16s(groupMLKEM768), prefixed16(hybrid), uint16s(groupX25519), prefixed16(x25519)))},
		{extQUICParameters, chromeParameters()},
		{extALPS, h3},
		{extECH, ech},
		{extTrustAnchors, prefixed16(chromeTrustAnchors)},
	}
	mrand.Shuffle(len(extensions), func(i, j int) { extensions[i], extensions[j] = extensions[j], extensions[i] })

	b := uint16s(0x0303)
	b = append(b, randomBytes(32)...)
	b = append(b, 0) // no session ID, as always in QUIC
	b = append(b, prefixed16(uint16s(0x1301, 0x1302, 0x1303))...)
	b = append(b, 1, 0) // no compression
	return tlsMessage(tlsClientHello, append(b, appendExtensions(extensions)...))
}

func appendExtensions(extensions []extension) []byte {
	var b []byte
	for _, e := range extensions {
		b = append(append(b, uint16s(e.kind)...), prefixed16(e.body)...)
	}
	return prefixed16(b)
}

func tlsMessage(kind byte, body []byte) []byte {
	return append([]byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

// chromeParameters returns the QUIC transport parameters of Chrome in random order.
func chromeParameters() []byte {
	number := func(id, value uint64) []byte {
		b := quicvarint.Append(nil, id)
		return quicvarint.Append(quicvarint.Append(b, uint64(quicvarint.Len(value))), value)
	}
	other := func(id uint64, value []byte) []byte {
		b := quicvarint.Append(quicvarint.Append(nil, id), uint64(len(value)))
		return append(b, value...)
	}
	// Reserved versions and parameters (GREASE)
	grease := mrand.Uint32()&0xf0f0f0f0 | 0x0a0a0a0a
	versions := []uint32{quicVersion, grease}
	if mrand.IntN(2) == 0 {
		versions[0], versions[1] = versions[1], versions[0]
	}
	information := binary.BigEndian.AppendUint32(nil, quicVersion)
	for _, v := range versions {
		information = binary.BigEndian.AppendUint32(information, v)
	}
	parameters := [][]byte{
		number(0x01, 30000),    // max_idle_timeout
		number(0x03, 1472),     // max_udp_payload_size
		number(0x04, 15728640), // initial_max_data
		number(0x05, 6291456),  // initial_max_stream_data
		number(0x06, 6291456),
		number(0x07, 6291456),
		number(0x08, 100), // initial_max_streams
		number(0x09, 103),
		other(0x0f, nil),         // initial_source_connection_id
		other(0x11, information), // version_information
		number(0x20, 65536),      // max_datagram_frame_size
		other(0x3128, []byte("ORIG")),
		other(31*(1<<30/31+mrand.Uint64N(1<<62/31-1<<30/31-1))+27, randomBytes(mrand.IntN(16))),
	}
	mrand.Shuffle(len(parameters), func(i, j int) { parameters[i], parameters[j] = parameters[j], parameters[i] })
	return slices.Concat(parameters...)
}

// clientHello is the relevant content of a ClientHello.
type clientHello struct {
	sessionID  []byte
	suites     []byte
	serverName string
	hybrid     []byte // key share for X25519MLKEM768
	payload    []byte // of ECH
	ticket     bool   // there is a pre_shared_key extension
}

func parseClientHello(message []byte) (h clientHello, ok bool) {
	r := reader{b: message}
	if r.uint(1) != tlsClientHello || r.uint(3) != uint64(len(message)-4) {
		return h, false
	}
	r.bytes(2 + 32)
	h.sessionID = r.bytes(r.uint(1))
	h.suites = r.bytes(r.uint(2))
	r.bytes(r.uint(1))
	all := reader{b: r.bytes(r.uint(2))}
	for len(all.b) > 0 && !all.bad {
		kind := all.uint(2)
		e := reader{b: all.bytes(all.uint(2))}
		switch kind {
		case extServerName:
			list := reader{b: e.bytes(e.uint(2))}
			if list.uint(1) == 0 {
				h.serverName = string(list.bytes(list.uint(2)))
			}
		case extKeyShare:
			shares := reader{b: e.bytes(e.uint(2))}
			for len(shares.b) > 0 && !shares.bad {
				if group, key := shares.uint(2), shares.bytes(shares.uint(2)); group == groupMLKEM768 {
					h.hybrid = key
				}
			}
		case extECH:
			if e.uint(1) == 0 {
				e.bytes(2 + 2 + 1)
				e.bytes(e.uint(2))
				h.payload = e.bytes(e.uint(2))
			}
		case extPreSharedKey:
			h.ticket = true
		}
	}
	return h, !r.bad && !all.bad
}

// buildServerHello returns the ServerHello of a site that selects X25519MLKEM768.
func buildServerHello(h *clientHello, share []byte) []byte {
	b := uint16s(0x0303)
	b = append(b, randomBytes(32)...)
	b = append(b, prefixed8(h.sessionID)...)
	suite := uint16(0x1301)
	for s := range slices.Chunk(h.suites, 2) {
		if v := binary.BigEndian.Uint16(s); v >= 0x1301 && v <= 0x1303 {
			suite = v // the first one that the client offers
			break
		}
	}
	b = append(append(b, uint16s(suite)...), 0)
	extensions := []extension{
		{extKeyShare, append(uint16s(groupMLKEM768), prefixed16(share)...)},
		{extSupportedVersions, uint16s(0x0304)},
	}
	if h.ticket {
		extensions = append(extensions, extension{extPreSharedKey, uint16s(0)})
	}
	return tlsMessage(tlsServerHello, append(b, appendExtensions(extensions)...))
}

// parseServerHello returns the key share of a ServerHello, if a client would accept it (RFC 8446, section
// 4.1.3).
func parseServerHello(message []byte) (share []byte, ok bool) {
	r := reader{b: message}
	if r.uint(1) != tlsServerHello || r.uint(3) != uint64(len(message)-4) || r.uint(2) != 0x0303 {
		return nil, false
	}
	r.bytes(32)
	session := r.bytes(r.uint(1))
	suite, compression := r.uint(2), r.uint(1)
	if len(session) != 0 || suite < 0x1301 || suite > 0x1303 || compression != 0 {
		return nil, false
	}
	all := reader{b: r.bytes(r.uint(2))}
	version := uint64(0)
	for len(all.b) > 0 && !all.bad {
		kind := all.uint(2)
		e := reader{b: all.bytes(all.uint(2))}
		switch kind {
		case extSupportedVersions:
			version = e.uint(2)
		case extKeyShare:
			if e.uint(2) == groupMLKEM768 {
				share = e.bytes(e.uint(2))
			}
		case extPreSharedKey:
		default:
			return nil, false // not offered by the client
		}
	}
	return share, !r.bad && !all.bad && len(r.b) == 0 && version == 0x0304 && share != nil
}
