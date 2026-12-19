package transportmetrics

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestBoundedResults(t *testing.T) {
	for i, err := range []error{nil, os.ErrDeadlineExceeded, fmt.Errorf("private text: %w", syscall.ECONNRESET), io.ErrUnexpectedEOF, fmt.Errorf("private text")} {
		before := counts[RealityReturned][i].Load()
		RealityReturned.Record(err)
		var b bytes.Buffer
		WriteMetrics(&b)
		want := fmt.Sprintf("xrayr_transport_stage_total{stage=\"reality_handshake\",result=%q} %d\n", results[i], before+1)
		if strings.Contains(b.String(), "private") || !strings.Contains(b.String(), want) {
			t.Fatalf("missing %s or leaked raw error", want)
		}
	}
}
