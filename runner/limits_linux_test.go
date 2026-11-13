//go:build linux

package runner

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
)

// The behavioral tests re-exec this test binary as a child that applies a limit
// via Rlimits.apply() and then tries to exceed it, proving the kernel enforces
// what apply() set. Dispatch on an env var so the child runs only the helper.
func TestMain(m *testing.M) {
	switch os.Getenv("RUNNER_LIMIT_HELPER") {
	case "fsize":
		os.Exit(helperFsize())
	case "nofile":
		os.Exit(helperNofile())
	default:
		os.Exit(m.Run())
	}
}

// helperFsize applies a 1 KiB file-size ceiling and tries to write 4 KiB. With
// SIGXFSZ ignored, the over-limit write must fail (EFBIG) -> exit 42; if the
// limit did not apply, the write succeeds -> exit 0.
func helperFsize() int {
	if err := (Rlimits{FileSizeBytes: 1024}).apply(); err != nil {
		return 3
	}
	signal.Ignore(syscall.SIGXFSZ)
	f, err := os.CreateTemp("", "rlim-fsize")
	if err != nil {
		return 4
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(make([]byte, 4096)); err != nil {
		return 42 // enforced
	}
	return 0 // not enforced
}

// helperNofile applies a low open-files ceiling and opens files until it fails.
// With the cap in place the failure must come well before 500 -> exit 42.
func helperNofile() int {
	if err := (Rlimits{OpenFiles: 24}).apply(); err != nil {
		return 3
	}
	var open []*os.File
	defer func() {
		for _, f := range open {
			f.Close()
		}
	}()
	for i := 0; i < 500; i++ {
		f, err := os.Open(os.DevNull)
		if err != nil {
			if len(open) < 100 {
				return 42 // capped early, as expected
			}
			return 5 // failed, but far too late
		}
		open = append(open, f)
	}
	return 0 // never hit the cap
}

func runLimitHelper(t *testing.T, which string) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestMain")
	cmd.Env = append(os.Environ(), "RUNNER_LIMIT_HELPER="+which)
	err := cmd.Run()
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	t.Fatalf("run helper %s: %v", which, err)
	return -1
}

func TestRlimitFileSizeEnforced(t *testing.T) {
	if got := runLimitHelper(t, "fsize"); got != 42 {
		t.Errorf("file-size limit not enforced: child exit %d, want 42", got)
	}
}

func TestRlimitOpenFilesEnforced(t *testing.T) {
	if got := runLimitHelper(t, "nofile"); got != 42 {
		t.Errorf("open-files limit not enforced: child exit %d, want 42", got)
	}
}
