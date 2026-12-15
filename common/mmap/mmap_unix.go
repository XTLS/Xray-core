//go:build unix

package mmap

import (
	"os"

	"golang.org/x/sys/unix"
)

func createTemp(dir string) (*os.File, error) {
	f, err := os.CreateTemp(dir, "xray-mmap-*")
	if err != nil {
		return nil, err
	}
	// The mapping holds the inode alive even after the descriptor is closed.
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func mapReadOnly(f *os.File, size int) ([]byte, error) {
	return unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ, unix.MAP_PRIVATE)
}

func unmap(data []byte) {
	unix.Munmap(data)
}
