//go:build unix && !linux

package runner

import "errors"

// cgroupRun is a stub off Linux: the enforcer only runs on Linux, so the cgroup
// tier is never applied in practice. Defined so the package builds on darwin for
// the logic-layer tests.
type cgroupRun struct{ dir string }

func newCgroupRun(runID string, lim CgroupLimits) (*cgroupRun, error) {
	if lim.Empty() {
		return nil, nil
	}
	return nil, errors.New("runner: cgroup limits require Linux")
}

func (c *cgroupRun) join(int) error  { return nil }
func (c *cgroupRun) summary() string { return "" }
func (c *cgroupRun) close()          {}

func enterCgroupNamespace() error {
	return errors.New("runner: cgroup namespace requires Linux")
}
