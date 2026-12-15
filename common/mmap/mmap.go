// Package mmap provides read-only file mappings with GC-managed lifetimes.
package mmap

import (
	"math"
	"os"
	"reflect"
	"runtime"
	"unsafe"

	"github.com/xtls/xray-core/common/platform"
)

// Mapping owns a read-only view. Share the pointer, never copy the value.
type Mapping struct {
	data string
}

// From writes the parts consecutively to one private file and maps it read-only.
func From[T ~string | ~[]byte](parts ...T) (*Mapping, error) {
	size := 0
	for _, part := range parts {
		if len(part) > math.MaxInt-size {
			return nil, os.ErrInvalid
		}
		size += len(part)
	}
	if size == 0 {
		return &Mapping{}, nil
	}
	dir := platform.NewEnvFlag(platform.MmapPath).GetValue(os.TempDir)
	if dir == "" {
		dir = os.TempDir()
	}
	f, err := createTemp(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Match the underlying type to avoid copying each part during conversion.
	for _, part := range parts {
		if reflect.TypeFor[T]().Kind() == reflect.String {
			_, err = f.WriteString(string(part))
		} else {
			_, err = f.Write([]byte(part))
		}
		if err != nil {
			return nil, err
		}
	}
	data, err := mapReadOnly(f, size)
	if err != nil {
		return nil, err
	}
	m := &Mapping{data: unsafe.String(unsafe.SliceData(data), len(data))}
	runtime.AddCleanup(m, unmap, data)
	return m, nil
}

// View returns the contents without copying. Keep m reachable until
// the last access to the view or any substring, using runtime.KeepAlive if needed.
func (m *Mapping) View() string {
	return m.data
}
