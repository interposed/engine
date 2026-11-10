//go:build unix && !linux

package main

import (
	"fmt"
	"os"
)

// runCmd is unavailable off Linux: the enforcing runtime is BPF-LSM. The policy
// inspection commands (validate/show/compile) still work everywhere.
func runCmd([]string) int {
	fmt.Fprintln(os.Stderr, "interposed run: the enforcing runtime requires Linux with BPF-LSM")
	return 1
}
