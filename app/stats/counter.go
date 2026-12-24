package stats

import "sync/atomic"

// Counter is an implementation of stats.Counter.
type counterImpl struct {
	value int64
}

// Value implements stats.Counter.
func (c *counterImpl) Value() int64 {
	return atomic.LoadInt64(&c.value)
}

// Set implements stats.Counter.
func (c *counterImpl) Set(newValue int64) int64 {
	return atomic.SwapInt64(&c.value, newValue)
}

// Add implements stats.Counter.
func (c *counterImpl) Add(delta int64) int64 {
	return atomic.AddInt64(&c.value, delta)
}
