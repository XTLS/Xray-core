package xdrive

import "time"

const (
	defaultSegmentBytes    = 512 * 1024
	defaultFlushInterval   = 20 * time.Millisecond
	defaultMinPollInterval = 50 * time.Millisecond
	defaultMaxPollInterval = 500 * time.Millisecond
	defaultEagerWindow     = 2 * time.Second
	defaultHoleTimeout     = 30 * time.Second
	defaultSessionTTL      = 5 * time.Minute
	defaultConcurrency     = 8

	maxSegmentBytes = 16 * 1024 * 1024
	maxConcurrency  = 256
)

type params struct {
	segmentBytes    int
	flushInterval   time.Duration
	minPollInterval time.Duration
	maxPollInterval time.Duration
	eagerWindow     time.Duration
	holeTimeout     time.Duration
	sessionTTL      time.Duration
	concurrency     int
}

func (p params) nextPollDelay(previous time.Duration, active bool) time.Duration {
	if active {
		return p.minPollInterval
	}
	return min(2*previous, p.maxPollInterval)
}

func millis(value uint32, fallback time.Duration) time.Duration {
	if value == 0 {
		return fallback
	}
	return time.Duration(value) * time.Millisecond
}

func seconds(value uint32, fallback time.Duration) time.Duration {
	if value == 0 {
		return fallback
	}
	return time.Duration(value) * time.Second
}

func capped(value uint32, fallback, limit int) int {
	if value == 0 {
		return fallback
	}
	if uint64(value) > uint64(limit) {
		return limit
	}
	return int(value)
}

func paramsForStorage(c *Config, storage backend) params {
	segmentDefault, segmentLimit, idlePoll := defaultSegmentBytes, maxSegmentBytes, defaultMaxPollInterval
	if _, drive := storage.(*driveStorage); drive {
		segmentDefault, segmentLimit, idlePoll = maxFramePayloadBytes, maxFramePayloadBytes, 200*time.Millisecond
	}
	minPoll := millis(c.PollIntervalMs, defaultMinPollInterval)
	return params{
		segmentBytes:    capped(c.SegmentBytes, segmentDefault, segmentLimit),
		flushInterval:   millis(c.FlushIntervalMs, defaultFlushInterval),
		minPollInterval: minPoll,
		maxPollInterval: max(minPoll, millis(c.MaxPollIntervalMs, idlePoll)),
		eagerWindow:     millis(c.EagerWindowMs, defaultEagerWindow),
		holeTimeout:     millis(c.HoleTimeoutMs, defaultHoleTimeout),
		sessionTTL:      seconds(c.SessionTtlSeconds, defaultSessionTTL),
		concurrency:     capped(c.Concurrency, defaultConcurrency, maxConcurrency),
	}
}
