// Package net is a drop-in replacement to Golang's net package, with some more functionalities.
package net // import "github.com/xtls/xray-core/common/net"

import (
	"net"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

// defines the maximum time an idle TCP session can survive in the tunnel, so
// it should be consistent across HTTP versions and with other transports.
const ConnIdleTimeout = 300 * time.Second

// consistent with quic-go
const QuicgoH3KeepAlivePeriod = 10 * time.Second

// consistent with chrome
const ChromeH2KeepAlivePeriod = 45 * time.Second

var ErrNotLocal = errors.New("the source address is not from local machine.")

type localIPCacheEntry struct {
	addrs      []net.Addr
	lastUpdate time.Time
}

var localIPCache = atomic.Pointer[localIPCacheEntry]{}

// InvalidateLocalIPCache makes the next IsLocal lookup read the interface addresses again.
func InvalidateLocalIPCache() {
	// Use a distinct expired entry even if the first lookup is still in progress.
	localIPCache.Store(&localIPCacheEntry{})
}

func IsLocal(ip net.IP) (bool, error) {
	entry := localIPCache.Load()
	for entry == nil || time.Since(entry.lastUpdate) > time.Minute {
		addrs, err := InterfaceAddrs()
		if err != nil {
			return false, err
		}
		// A concurrent invalidation or refresh supersedes this snapshot.
		localIPCache.CompareAndSwap(entry, &localIPCacheEntry{
			addrs:      addrs,
			lastUpdate: time.Now(),
		})
		entry = localIPCache.Load()
	}
	for _, addr := range entry.addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ipnet.IP.Equal(ip) {
				return true, nil
			}
		}
	}
	return false, nil
}
