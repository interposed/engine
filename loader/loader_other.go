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

// Loader is unavailable off Linux.
type Loader struct{}

// New always fails off Linux.
func New() (*Loader, error) {
	return nil, errUnsupported()
}

// Preflight always refuses off Linux, with ErrUnsupported.
func Preflight() error {
	return preflight(preflightEnv{goos: runtime.GOOS, goarch: runtime.GOARCH})
}

func errUnsupported() error {
	return errors.New("loader: the BPF-LSM enforcer requires Linux, not " + runtime.GOOS)
}
