package utils

import (
	"strings"
	"testing"
	"time"
)

// The dates are those of chromiumdash.appspot.com and product-details.mozilla.org.
func TestBrowserVersionsFollowReleases(t *testing.T) {
	for name, releases := range map[string]map[int]string{
		"chrome":  {153: "2026-09-08", 156: "2026-10-20", 159: "2026-12-08", 160: "2027-01-05", 161: "2027-01-19", 162: "2027-02-02", 163: "2027-02-16", 164: "2027-03-02", 165: "2027-03-16"},
		"firefox": {155: "2026-09-01", 156: "2026-09-15", 157: "2026-09-29", 158: "2026-10-13", 159: "2026-10-27", 160: "2026-11-10", 161: "2026-11-24", 162: "2026-12-08", 163: "2027-01-08"},
	} {
		first := map[string]int{"chrome": 153, "firefox": 155}[name]
		released, _ := time.Parse(time.DateOnly, releases[first])
		for version, date := range releases {
			day, _ := time.Parse(time.DateOnly, date)
			if v := twoWeekVersion(first, released, day.Add(-time.Hour), 0); v >= version && version > first {
				t.Errorf("%s %d is named before it is out on %s", name, v, date)
			}
			if v := twoWeekVersion(first, released, day.AddDate(0, 0, 13), 1); v < version-4 {
				t.Errorf("%s is %d after the release of %d", name, v, version)
			}
		}
	}
	for _, year := range []int{1970, 2018, 2026} {
		v := twoWeekVersion(153, time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC), time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC), 1)
		if v != 153 {
			t.Error("chrome is ", v, " in ", year)
		}
		getGreasedChUa(v, "chrome")
	}
	if !strings.Contains(MSEdgeUA, " Edg/") {
		t.Error(MSEdgeUA)
	}
}
