// Package mmap provides read-only file mappings with GC-managed lifetimes.
package mmap

import (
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

// From copies src to a private temporary file and maps it read-only.
func From[T ~string | ~[]byte](src T) (*Mapping, error) {
	if len(src) == 0 {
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
	// Match the underlying type to avoid copying src during conversion.
	if reflect.TypeFor[T]().Kind() == reflect.String {
		_, err = f.WriteString(string(src))
	} else {
		_, err = f.Write([]byte(src))
	}
	if err != nil {
		return nil, err
	}
	data, err := mapReadOnly(f, len(src))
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
