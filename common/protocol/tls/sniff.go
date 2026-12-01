package tls

import (
	"encoding/binary"
	"errors"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol"
)

type SniffHeader struct {
	domain string
}

func (h *SniffHeader) Protocol() string {
	return "tls"
}

func (h *SniffHeader) Domain() string {
	return h.domain
}

var (
	errNotTLS         = errors.New("not TLS header")
	errNotClientHello = errors.New("not client hello")
)

func IsValidTLSVersion(major, minor byte) bool {
	return major == 3
}

// ReadClientHello returns server name (if any) from TLS client hello message.
// https://github.com/golang/go/blob/master/src/crypto/tls/handshake_messages.go#L300
func ReadClientHello(data []byte, h *SniffHeader) error {
	if len(data) < 42 {
		return common.ErrNoClue
	}
	sessionIDLen := int(data[38])
	if sessionIDLen > 32 || len(data) < 39+sessionIDLen {
		return common.ErrNoClue
	}
	data = data[39+sessionIDLen:]
	if len(data) < 2 {
		return common.ErrNoClue
	}
	// cipherSuiteLen is the number of bytes of cipher suite numbers. Since
	// they are uint16s, the number must be even.
	cipherSuiteLen := int(data[0])<<8 | int(data[1])
	if cipherSuiteLen%2 == 1 || len(data) < 2+cipherSuiteLen {
		return errNotClientHello
	}
	data = data[2+cipherSuiteLen:]
	if len(data) < 1 {
		return common.ErrNoClue
	}
	compressionMethodsLen := int(data[0])
	if len(data) < 1+compressionMethodsLen {
		return common.ErrNoClue
	}
	data = data[1+compressionMethodsLen:]

	if len(data) < 2 {
		return errNotClientHello
	}

	extensionsLength := int(data[0])<<8 | int(data[1])
	data = data[2:]
	if extensionsLength != len(data) {
		return errNotClientHello
	}

	for len(data) != 0 {
		if len(data) < 4 {
			return errNotClientHello
		}
		extension := uint16(data[0])<<8 | uint16(data[1])
		length := int(data[2])<<8 | int(data[3])
		data = data[4:]
		if len(data) < length {
			return errNotClientHello
		}

		if extension == 0x00 { /* extensionServerName */
			d := data[:length]
			if len(d) < 2 {
				return errNotClientHello
			}
			namesLen := int(d[0])<<8 | int(d[1])
			d = d[2:]
			if len(d) != namesLen {
				return errNotClientHello
			}
			for len(d) > 0 {
				if len(d) < 3 {
					return errNotClientHello
				}
				nameType := d[0]
				nameLen := int(d[1])<<8 | int(d[2])
				d = d[3:]
				if len(d) < nameLen {
					return errNotClientHello
				}
				if nameType == 0 {
					// RFC 6066 requires a non-empty HostName.
					if nameLen == 0 {
						return errNotClientHello
					}
					// QUIC separated across packets
					// May cause the serverName to be incomplete
					b := byte(0)
					for _, b = range d[:nameLen] {
						if b <= ' ' {
							return protocol.ErrProtoNeedMoreData
						}
					}
					// An SNI value may not include a
					// trailing dot. See
					// https://tools.ietf.org/html/rfc6066#section-3.
					if b == '.' {
						return errNotClientHello
					}
					serverName := string(d[:nameLen])
					h.domain = serverName
					return nil
				}
				d = d[nameLen:]
			}
		}
		data = data[length:]
	}

	return errNotTLS
}

const (
	tlsRecordHeaderLen      = 5
	tlsHandshakeHeaderLen   = 4
	tlsRecordTypeHandshake  = 0x16
	tlsHandshakeClientHello = 0x01
	maxTLSRecordPayload     = 1 << 14 // 16384 bytes (RFC 8446 §5.1)
	maxClientHelloLen       = 32767   // bounded by dispatcher sniffer buffer
	minClientHelloLen       = 42
)

func SniffTLS(b []byte) (*SniffHeader, error) {
	if len(b) < tlsRecordHeaderLen {
		return nil, common.ErrNoClue
	}

	if b[0] != tlsRecordTypeHandshake {
		return nil, errNotTLS
	}
	if !IsValidTLSVersion(b[1], b[2]) {
		return nil, errNotTLS
	}
	recordLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recordLen == 0 || recordLen > maxTLSRecordPayload {
		return nil, errNotTLS
	}

	// Fast path for a single-record ClientHello (zero extra allocations).
	availFirst := len(b) - tlsRecordHeaderLen
	if availFirst >= tlsHandshakeHeaderLen && recordLen >= tlsHandshakeHeaderLen {
		if b[tlsRecordHeaderLen] != tlsHandshakeClientHello {
			return nil, errNotClientHello
		}
		handshakeLen := int(b[6])<<16 | int(b[7])<<8 | int(b[8])
		totalLen := tlsHandshakeHeaderLen + handshakeLen
		if totalLen < minClientHelloLen || totalLen > maxClientHelloLen {
			return nil, errNotClientHello
		}
		if totalLen <= recordLen {
			if availFirst < totalLen {
				return nil, protocol.ErrProtoNeedMoreData
			}
			h := &SniffHeader{}
			if err := ReadClientHello(b[tlsRecordHeaderLen:tlsRecordHeaderLen+totalLen], h); err != nil {
				return nil, err
			}
			return h, nil
		}
	}

	// Pass 1: validate consecutive TLS Handshake records without allocating,
	// reconstruct the 4-byte handshake header across record boundaries if needed,
	// and verify that all totalLen bytes are available in b.
	var hdr [tlsHandshakeHeaderLen]byte
	hdrLen := 0
	totalLen := -1
	availPayload := 0
	offset := 0

	for offset < len(b) {
		rem := len(b) - offset
		if rem < tlsRecordHeaderLen {
			if b[offset] != tlsRecordTypeHandshake {
				return nil, errNotTLS
			}
			if rem >= 3 {
				if !IsValidTLSVersion(b[offset+1], b[offset+2]) {
					return nil, errNotTLS
				}
			} else if rem == 2 && !IsValidTLSVersion(b[offset+1], 0x01) {
				return nil, errNotTLS
			}
			return nil, protocol.ErrProtoNeedMoreData
		}

		if b[offset] != tlsRecordTypeHandshake {
			return nil, errNotTLS
		}
		if !IsValidTLSVersion(b[offset+1], b[offset+2]) {
			return nil, errNotTLS
		}
		recLen := int(binary.BigEndian.Uint16(b[offset+3 : offset+5]))
		if recLen == 0 || recLen > maxTLSRecordPayload {
			return nil, errNotTLS
		}

		payloadStart := offset + tlsRecordHeaderLen
		recAvail := min(recLen, len(b)-payloadStart)

		if hdrLen < tlsHandshakeHeaderLen && recAvail > 0 {
			n := copy(hdr[hdrLen:], b[payloadStart:payloadStart+recAvail])
			hdrLen += n
			if hdr[0] != tlsHandshakeClientHello {
				return nil, errNotClientHello
			}
			if hdrLen == tlsHandshakeHeaderLen {
				handshakeLen := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
				totalLen = tlsHandshakeHeaderLen + handshakeLen
				if totalLen < minClientHelloLen || totalLen > maxClientHelloLen {
					return nil, errNotClientHello
				}
			}
		}

		availPayload += recAvail
		if totalLen > 0 && availPayload >= totalLen {
			break
		}

		if recAvail < recLen {
			return nil, protocol.ErrProtoNeedMoreData
		}
		offset = payloadStart + recLen
	}

	if totalLen < 0 || availPayload < totalLen {
		return nil, protocol.ErrProtoNeedMoreData
	}

	// Pass 2: reassemble the ClientHello payload across consecutive Handshake records.
	clientHello := make([]byte, 0, totalLen)
	offset = 0
	for len(clientHello) < totalLen {
		recLen := int(binary.BigEndian.Uint16(b[offset+3 : offset+5]))
		payloadStart := offset + tlsRecordHeaderLen
		take := min(recLen, totalLen-len(clientHello))
		clientHello = append(clientHello, b[payloadStart:payloadStart+take]...)
		offset = payloadStart + recLen
	}

	h := &SniffHeader{}
	if err := ReadClientHello(clientHello, h); err != nil {
		return nil, err
	}
	return h, nil
}
