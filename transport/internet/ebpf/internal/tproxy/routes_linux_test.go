//go:build linux

package tproxy

import "testing"

func wantEnsure(t *testing.T, changed bool) {
	t.Helper()
	got, err := Ensure()
	if err != nil {
		t.Fatal(err)
	}
	if got != changed {
		t.Fatalf("Ensure changed = %v, want %v", got, changed)
	}
}

func wantRoutes(t *testing.T, present bool) {
	t.Helper()
	for _, f := range families {
		got, err := f.routePresent()
		if err != nil {
			t.Fatal(err)
		}
		if got != present {
			t.Fatalf("%s route present = %v, want %v", f, got, present)
		}
	}
}
