//go:build !linux

package runner

import "errors"

// apply is a no-op-with-error off Linux: the enforcer only runs on Linux, so the
// stub's limit application is never reached in practice. Defined so the package
// builds on darwin for the logic-layer tests.
func (r Rlimits) apply() error {
	if r.Empty() {
		return nil
	}
	return errors.New("runner: resource limits require Linux")
}
