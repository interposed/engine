package loader

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// lsmListPath is where the kernel lists the security modules that are active,
// in call order. It is fixed at boot from the lsm= kernel parameter.
const lsmListPath = "/sys/kernel/security/lsm"

// ErrBPFLSMInactive means the kernel was built with BPF-LSM but booted without
// it in the active list. LSM programs still load and attach on such a kernel,
// with no error, and are then never called: nothing is held and nothing is
// recorded. Reporting a live kernel tier there would be a false claim, so the
// loader refuses instead.
var ErrBPFLSMInactive = errors.New("loader: bpf is not in the kernel's active LSM list")

// bpfLSMActive reports whether "bpf" is one of the modules in the kernel's
// comma-separated active list.
func bpfLSMActive(list string) bool {
	for _, m := range strings.Split(strings.TrimSpace(list), ",") {
		if strings.TrimSpace(m) == "bpf" {
			return true
		}
	}
	return false
}

// checkBPFLSM refuses when the list at path does not name bpf, and also when
// the list cannot be read at all (securityfs not mounted). An unreadable list
// used to be let through on the theory that the attach would be the evidence;
// it is not - on a kernel without bpf in the active list every program
// attaches cleanly and none is ever called. What cannot be shown to enforce is
// refused: fail closed.
func checkBPFLSM(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%w: %s (%v); is securityfs mounted?", ErrLSMListUnreadable, path, err)
	}
	if bpfLSMActive(string(b)) {
		return nil
	}
	return fmt.Errorf("%w (active: %s); the hooks would attach and never run - add bpf to the lsm= kernel parameter and reboot",
		ErrBPFLSMInactive, strings.TrimSpace(string(b)))
}
