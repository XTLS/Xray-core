// Package transportmetrics counts server observations without connection labels.
// Different listeners and multiplexed streams are not a single cohort.
package transportmetrics

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"syscall"
)

type Stage uint8

const (
	TCPAccepted Stage = iota
	RealityStarted
	FirstByte
	HelloFramed
	OtherPrefix
	PrefixEmpty
	PrefixPartial
	DeadlineError
	RealityReturned
	VLESSStarted
	VLESSFirstRead
	VLESSHeader
	VLESSFallback
	VLESSDispatch
)

var names = [...]string{
	TCPAccepted: "tcp_accepted", RealityStarted: "reality_started",
	FirstByte: "reality_first_byte", HelloFramed: "reality_hello_framed",
	OtherPrefix: "reality_other_prefix", PrefixEmpty: "reality_empty",
	PrefixPartial: "reality_partial", DeadlineError: "reality_deadline_setup",
	RealityReturned: "reality_handshake", VLESSStarted: "vless_started",
	VLESSFirstRead: "vless_first_read", VLESSHeader: "vless_header",
	VLESSFallback: "vless_fallback", VLESSDispatch: "vless_dispatch",
}
var results = [...]string{"ok", "timeout", "reset", "eof", "other"}
var counts [len(names)][len(results)]atomic.Uint64

func result(err error) int {
	if err == nil {
		return 0
	}
	var e net.Error
	switch {
	case errors.As(err, &e) && e.Timeout():
		return 1
	case errors.Is(err, syscall.ECONNRESET):
		return 2
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return 3
	default:
		return 4
	}
}

func (s Stage) Record(err error) {
	counts[s][result(err)].Add(1)
}

func WriteMetrics(w io.Writer) {
	fmt.Fprintln(w, "# TYPE xrayr_transport_stage_total counter")
	for s, name := range names {
		for i, label := range results {
			// Publish zeroes before the first error so rare events show up in increase().
			switch Stage(s) {
			case PrefixEmpty, PrefixPartial, DeadlineError:
				if i == 0 {
					continue
				}
			case RealityReturned, VLESSFirstRead, VLESSHeader:
			default:
				if i != 0 {
					continue
				}
			}
			fmt.Fprintf(w, "xrayr_transport_stage_total{stage=%q,result=%q} %d\n", name, label, counts[s][i].Load())
		}
	}
}
