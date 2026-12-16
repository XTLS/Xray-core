//go:build !unix && !windows

package mmap

import (
	"errors"
	"os"
)

func createTemp(string) (*os.File, error)       { return nil, errors.ErrUnsupported }
func mapReadOnly(*os.File, int) ([]byte, error) { return nil, errors.ErrUnsupported }
func unmap([]byte)                              {}
