//go:build !linux

package ebpf

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
)

// Watcher keeps the tproxy program attached to matching interfaces.
type Watcher struct{}

// Watch is only supported on Linux.
func Watch(context.Context, WatchOptions) (*Watcher, error) {
	return nil, errors.New("tproxy ebpf is only supported on Linux")
}

// Close does nothing.
func (w *Watcher) Close() error {
	return nil
}
