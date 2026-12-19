package reality

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/transportmetrics"
)

func prefixCount(t *testing.T, stage, result string) int {
	t.Helper()
	var b bytes.Buffer
	transportmetrics.WriteMetrics(&b)
	key := fmt.Sprintf("xrayr_transport_stage_total{stage=%q,result=%q} ", stage, result)
	_, rest, ok := strings.Cut(b.String(), key)
	var n int
	if _, err := fmt.Sscan(rest, &n); !ok || err != nil {
		t.Fatalf("missing %s", key)
	}
	return n
}
func TestPrefixMetrics(t *testing.T) {
	for _, tc := range []struct {
		wire          []byte
		stage, result string
	}{
		{nil, "reality_empty", "eof"},
		{[]byte{22, 3}, "reality_partial", "eof"},
		{[]byte{0}, "reality_other_prefix", "ok"},
		{append(record([]byte{1, 0}), record([]byte{0, 1, 3})...), "reality_hello_framed", "ok"},
	} {
		before := prefixCount(t, tc.stage, tc.result)
		_, _ = readClientHelloPrefix(bytes.NewReader(tc.wire))
		if prefixCount(t, tc.stage, tc.result) != before+1 {
			t.Errorf("wrong increment for %s", tc.stage)
		}
	}
}
