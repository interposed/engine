//go:build !linux

package ambient

import (
	"context"
	"errors"
	"log/slog"
)

// ExecFeeder is a no-op off Linux: the process connector it uses is a Linux
// netlink facility, and ambient kernel enforcement only runs on Linux. This stub
// exists so the package still builds on macOS/Windows dev hosts.
type ExecFeeder struct {
	Sweeper *Sweeper
	Log     *slog.Logger
}

// Run always fails off Linux; the caller falls back to the periodic sweep.
func (f *ExecFeeder) Run(context.Context) error {
	return errors.New("exec feeder: the process connector is Linux-only")
}
