//go:build !linux

// Package loader's BPF enforcer is Linux-only. On other platforms New returns an
// error so the package still builds (and the portable enforcer.Noop can be used
// for tests and composition). This keeps `go build ./...` green on the darwin
// development machine.
package loader

import (
	"errors"
	"runtime"
)

// ErrUnsupported is returned by New on any non-Linux platform.
var ErrUnsupported = errors.New("loader: the BPF-LSM enforcer requires Linux")

// Loader is unavailable off Linux.
type Loader struct{}

// New always fails off Linux.
func New() (*Loader, error) {
	return nil, errUnsupported()
}

func errUnsupported() error {
	return errors.New("loader: the BPF-LSM enforcer requires Linux, not " + runtime.GOOS)
}
