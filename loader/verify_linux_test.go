//go:build linux && verifier

package loader

import (
	"os"
	"testing"
)

// TestKernelAcceptsEveryProgram loads every embedded object and fails when the
// kernel verifier refuses one. Build it after `make bpf CLANG=<compiler>`: the
// result is a statement about that compiler's output on this kernel.
//
// It exists because the same source once loaded when built with clang 19 and
// was refused when built with clang 18 or 21 (an unbounded size on a string
// read in common.bpf.h). The `verifier` tag is an explicit opt-in, so a run
// that cannot load programs is a failure, never a skip.
func TestKernelAcceptsEveryProgram(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("loading BPF programs needs root; run the compiled test binary with sudo")
	}
	if err := Verify(); err != nil {
		t.Fatalf("the kernel refused the embedded objects: %v", err)
	}
}
