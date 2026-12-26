package burst

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestScheduledCleanupKeepsNewProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewHealthPing(t.Context(), nil, nil)
		var tags []string
		resume := make(chan struct{})
		h.StartScheduler(func() ([]string, error) {
			snapshot := tags
			<-resume
			return snapshot, nil
		})
		defer h.StopScheduler()
		synctest.Wait()

		// The scheduled round has already seen an empty group. Add a probe
		// before it can finish and prune the results.
		tags = []string{"new"}
		h.PutResult("new", time.Millisecond)
		close(resume)
		synctest.Wait()
		if h.Results["new"] == nil {
			t.Fatal("scheduled cleanup dropped a newly probed outbound")
		}
	})
}
