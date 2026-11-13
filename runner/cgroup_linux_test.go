//go:build linux

package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// requireCgroup skips unless the test runs as root on a cgroup v2 host that has
// delegated the memory, pids and cpu controllers (the Phase-1 trio). These tests
// touch the real cgroup filesystem, so they only run where that is safe.
func requireCgroup(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("cgroup tests need root")
	}
	root, err := findCgroup2Root()
	if err != nil {
		t.Skipf("no cgroup v2: %v", err)
	}
	ctrls, _ := os.ReadFile(filepath.Join(root, "cgroup.controllers"))
	for _, need := range []string{"memory", "pids", "cpu"} {
		if !strings.Contains(string(ctrls), need) {
			t.Skipf("controller %q not available at root (%s)", need, strings.TrimSpace(string(ctrls)))
		}
	}
	return root
}

func TestCgroupRunAppliesKnobsAndPinsSwap(t *testing.T) {
	requireCgroup(t)
	lim := CgroupLimits{MemoryMaxBytes: 64 << 20, PidsMax: 32, CPUPercent: 25}
	cg, err := newCgroupRun("run-test-knobs-"+runSuffix(), lim)
	if err != nil {
		t.Fatalf("newCgroupRun: %v", err)
	}
	t.Cleanup(cg.close)

	read := func(f string) string {
		b, err := os.ReadFile(filepath.Join(cg.dir, f))
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		return strings.TrimSpace(string(b))
	}
	if got := read("memory.max"); got != "67108864" {
		t.Errorf("memory.max = %s, want 67108864", got)
	}
	if got := read("pids.max"); got != "32" {
		t.Errorf("pids.max = %s, want 32", got)
	}
	if got := read("cpu.max"); got != "25000 100000" {
		t.Errorf("cpu.max = %q, want \"25000 100000\"", got)
	}
	// A memory ceiling must be a hard total-memory bound, not RSS-only (see the
	// swap-escape gotcha): memory.swap.max is pinned to 0.
	if got := read("memory.swap.max"); got != "0" {
		t.Errorf("memory.swap.max = %s, want 0 (hard ceiling, no swap escape)", got)
	}
}

func TestCgroupRunJoinConfinesAndTeardownReaps(t *testing.T) {
	requireCgroup(t)
	cg, err := newCgroupRun("run-test-join-"+runSuffix(), CgroupLimits{PidsMax: 64})
	if err != nil {
		t.Fatalf("newCgroupRun: %v", err)
	}
	dir := cg.dir

	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		cg.close()
		t.Fatalf("start sleep: %v", err)
	}
	if err := cg.join(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		cg.close()
		t.Fatalf("join: %v", err)
	}
	procs, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	inProcs := false
	for _, f := range strings.Fields(string(procs)) {
		if f == strconv.Itoa(cmd.Process.Pid) {
			inProcs = true
		}
	}
	if !inProcs {
		t.Errorf("joined pid %d not in cgroup.procs %q", cmd.Process.Pid, strings.TrimSpace(string(procs)))
	}

	// Teardown must reap the member (cgroup.kill) and remove the cgroup.
	cg.close()
	done := make(chan struct{})
	go func() { _, _ = cmd.Process.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("teardown did not reap the joined process within 5s")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("run cgroup %s not removed after close (stat err: %v)", dir, err)
	}
}

func runSuffix() string {
	return strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano()&0xffffff, 10)
}
