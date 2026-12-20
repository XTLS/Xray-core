package wireguard

import (
	"strings"
	"testing"
)

func TestCacheWallClockDeadline(t *testing.T) {
	c := &cache{m: make(map[string]entry)}
	c.Cache("example.com", []string{"127.0.0.1"}, 300)
	if d := c.m["example.com"].deadline; strings.Contains(d.String(), "m=") {
		t.Fatal("deadline carries a monotonic reading: ", d)
	}
}
