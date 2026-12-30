//go:build !linux

package internet

func parseUDPSegmentSize(_ []byte) (uint16, int, bool) {
	return 0, 0, false
}

func rewriteUDPSegmentSize(_ []byte, oob []byte, _ int, _ uint16) []byte {
	return oob
}

func stripUDPSegment(_ []byte, oob []byte) []byte {
	return oob
}
