//go:build linux

package internet

import (
	"encoding/binary"

	"golang.org/x/sys/unix"
)

func parseUDPSegmentSize(oob []byte) (gsoSize uint16, valueOffset int, found bool) {
	rem := oob
	for len(rem) > 0 {
		hdr, body, next, err := unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			return 0, 0, false
		}
		if hdr.Level == unix.IPPROTO_UDP && hdr.Type == unix.UDP_SEGMENT && len(body) == 2 {
			chunkStart := len(oob) - len(rem)
			bodyStart := chunkStart + unix.CmsgSpace(0)
			return binary.NativeEndian.Uint16(body), bodyStart, true
		}
		rem = next
	}
	return 0, 0, false
}

func rewriteUDPSegmentSize(dst, oob []byte, valueOffset int, newSize uint16) []byte {
	out := append(dst[:0], oob...)
	binary.NativeEndian.PutUint16(out[valueOffset:valueOffset+2], newSize)
	return out
}

func stripUDPSegment(dst, oob []byte) []byte {
	out := dst[:0]
	rem := oob
	for len(rem) > 0 {
		hdr, _, next, err := unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			return append(dst[:0], oob...)
		}
		chunkLen := len(rem) - len(next)
		if !(hdr.Level == unix.IPPROTO_UDP && hdr.Type == unix.UDP_SEGMENT) {
			out = append(out, rem[:chunkLen]...)
		}
		rem = next
	}
	return out
}
