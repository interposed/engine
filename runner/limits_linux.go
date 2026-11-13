//go:build linux

package runner

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// apply sets each non-zero limit on the CURRENT process, soft and hard to the
// same value so the target cannot raise it back after exec. The stub calls this
// just before exec, so the target and its descendants inherit the ceilings.
func (r Rlimits) apply() error {
	set := func(name string, res int, val uint64) error {
		if val == 0 {
			return nil // unset: leave the inherited limit
		}
		lim := unix.Rlimit{Cur: val, Max: val}
		if err := unix.Setrlimit(res, &lim); err != nil {
			return fmt.Errorf("setrlimit %s=%d: %w", name, val, err)
		}
		return nil
	}
	if err := set("cpu", unix.RLIMIT_CPU, r.CPUSeconds); err != nil {
		return err
	}
	if err := set("as", unix.RLIMIT_AS, r.MemoryBytes); err != nil {
		return err
	}
	if err := set("fsize", unix.RLIMIT_FSIZE, r.FileSizeBytes); err != nil {
		return err
	}
	if err := set("nofile", unix.RLIMIT_NOFILE, r.OpenFiles); err != nil {
		return err
	}
	if err := set("nproc", unix.RLIMIT_NPROC, r.Processes); err != nil {
		return err
	}
	return nil
}
