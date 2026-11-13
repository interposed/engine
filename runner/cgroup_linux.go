//go:build linux

package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// cgroupParentName is the fixed parent directory under the cgroup2 root that
// holds every run's transient cgroup. Created once and left in place.
const cgroupParentName = "interposed"

// cgroupRun is a transient per-run cgroup v2 confining the supervised tree.
type cgroupRun struct {
	dir  string // absolute path of the per-run cgroup
	kill bool   // cgroup.kill is available (kernel >= 5.14)
}

// newCgroupRun creates and configures a per-run cgroup for lim under the cgroup2
// root and returns a handle the caller joins the tree into. Fail-closed: any
// error means the run must be refused, never run a tree that asked for a cap
// uncapped. runID must be unique on the host.
func newCgroupRun(runID string, lim CgroupLimits) (*cgroupRun, error) {
	root, err := findCgroup2Root()
	if err != nil {
		return nil, err
	}

	// Controllers this run needs, derived from which knobs are set.
	var ctrls []string
	if lim.MemoryMaxBytes != 0 {
		ctrls = append(ctrls, "memory")
	}
	if lim.PidsMax != 0 {
		ctrls = append(ctrls, "pids")
	}
	if lim.CPUPercent != 0 {
		ctrls = append(ctrls, "cpu")
	}

	parent := filepath.Join(root, cgroupParentName)
	if err := os.Mkdir(parent, 0o755); err != nil && !os.IsExist(err) {
		return nil, fmt.Errorf("cgroup: create parent %s: %w", parent, err)
	}
	// Delegate the controllers down to the run cgroup: the root must advertise
	// them in its subtree_control (usually already so on a systemd host), and so
	// must the parent. Best-effort and idempotent; a controller that could not be
	// enabled is caught below by the knob-file check, which fails the run closed.
	enableControllers(root, ctrls)
	enableControllers(parent, ctrls)

	dir := filepath.Join(parent, runID)
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, fmt.Errorf("cgroup: create run cgroup %s: %w", dir, err)
	}
	cg := &cgroupRun{dir: dir}

	// Verify each requested controller was delegated (its knob file exists) and
	// write the knob. A missing file means the controller was not delegated to
	// this cgroup: fail the run closed naming the controller rather than silently
	// dropping the cap.
	type knob struct{ file, val, ctrl string }
	var knobs []knob
	if lim.MemoryMaxBytes != 0 {
		knobs = append(knobs, knob{"memory.max", strconv.FormatUint(lim.MemoryMaxBytes, 10), "memory"})
	}
	if lim.PidsMax != 0 {
		knobs = append(knobs, knob{"pids.max", strconv.FormatUint(lim.PidsMax, 10), "pids"})
	}
	if lim.CPUPercent != 0 {
		// cpu.max is "<quota_us> <period_us>"; period fixed at 100000us, so
		// quota = percent/100 * 100000 = percent * 1000.
		knobs = append(knobs, knob{"cpu.max", fmt.Sprintf("%d 100000", uint64(lim.CPUPercent)*1000), "cpu"})
	}
	for _, k := range knobs {
		p := filepath.Join(dir, k.file)
		if _, err := os.Stat(p); err != nil {
			cg.close()
			return nil, fmt.Errorf("cgroup: controller %q not delegated to %s (no %s); refusing to run uncapped", k.ctrl, dir, k.file)
		}
		if err := os.WriteFile(p, []byte(k.val), 0o644); err != nil {
			cg.close()
			return nil, fmt.Errorf("cgroup: set %s=%s: %w", k.file, k.val, err)
		}
	}
	// A memory ceiling must bound TOTAL memory, not just RSS. memory.max caps RSS
	// alone: on a host with swap the tree pushes pages to swap and sails past the
	// ceiling instead of being OOM-killed. Pin memory.swap.max=0 so memory.max is
	// a hard ceiling that OOM-kills on breach, as intended. Best-effort: the file
	// is absent on a swapless host or one without swap accounting.
	if lim.MemoryMaxBytes != 0 {
		swapFile := filepath.Join(dir, "memory.swap.max")
		if _, err := os.Stat(swapFile); err == nil {
			_ = os.WriteFile(swapFile, []byte("0"), 0o644)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "cgroup.kill")); err == nil {
		cg.kill = true
	}
	return cg, nil
}

// join moves pid (and therefore its future descendants) into the run cgroup. pid
// is the stopped trampoline; moving a stopped process is fine, and by the time it
// resumes and execs the whole tree is already confined.
func (c *cgroupRun) join(pid int) error {
	p := filepath.Join(c.dir, "cgroup.procs")
	if err := os.WriteFile(p, []byte(strconv.Itoa(pid)), 0o644); err != nil {
		return fmt.Errorf("cgroup: join pid %d into %s: %w", pid, c.dir, err)
	}
	return nil
}

// summary reads the cgroup's accounting into a one-line run-scoped resource
// report (peak memory, OOM kills, pids high-water hits, CPU used). Best-effort:
// a field the kernel does not expose is simply omitted.
func (c *cgroupRun) summary() string {
	var b strings.Builder
	b.WriteString("resource summary:")
	if v, ok := readCgVal(c.dir, "memory.peak"); ok {
		fmt.Fprintf(&b, " mem.peak=%s", v)
	}
	if n := readCgKey(c.dir, "memory.events", "oom_kill"); n != "" && n != "0" {
		fmt.Fprintf(&b, " oom_kill=%s", n)
	}
	if n := readCgKey(c.dir, "pids.events", "max"); n != "" && n != "0" {
		fmt.Fprintf(&b, " pids.max_hits=%s", n)
	}
	if n := readCgKey(c.dir, "cpu.stat", "usage_usec"); n != "" {
		fmt.Fprintf(&b, " cpu.usage_usec=%s", n)
	}
	b.WriteString("\n")
	return b.String()
}

// close reaps any stragglers and removes the run cgroup. Best-effort: a teardown
// failure is the caller's to log, never fatal to the run's exit code.
func (c *cgroupRun) close() {
	if c == nil || c.dir == "" {
		return
	}
	if c.kill {
		_ = os.WriteFile(filepath.Join(c.dir, "cgroup.kill"), []byte("1"), 0o644)
	} else {
		killStragglers(c.dir)
	}
	// rmdir can race the kernel freeing the cgroup after the last member exits;
	// retry briefly on EBUSY, then give up (a leaked empty cgroup is harmless).
	for i := 0; i < 50; i++ {
		if err := unix.Rmdir(c.dir); err == nil || os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// enterCgroupNamespace puts the caller in a new cgroup namespace rooted at its
// current cgroup. Called by the trampoline after it is joined into the run
// cgroup and before exec, so the tree cannot name or migrate to an ancestor.
func enterCgroupNamespace() error {
	return unix.Unshare(unix.CLONE_NEWCGROUP)
}

// findCgroup2Root returns the mount point of the cgroup v2 filesystem, or an
// error if cgroup v2 is not mounted (this tier requires it).
func findCgroup2Root() (string, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", fmt.Errorf("cgroup: read mountinfo: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		// mountinfo: <fields...> - <fstype> <source> <superopts>
		pre, post, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		if !strings.HasPrefix(post, "cgroup2 ") {
			continue
		}
		fields := strings.Fields(pre)
		if len(fields) >= 5 {
			return fields[4], nil // the mount point
		}
	}
	return "", fmt.Errorf("cgroup: no cgroup v2 filesystem mounted; this tier requires cgroup v2 (see docs/CGROUP-LIMITS.md)")
}

// enableControllers writes "+<ctrl>..." to dir/cgroup.subtree_control so a child
// cgroup gets those controllers. Best-effort and idempotent (an already-enabled
// controller is a no-op); a real failure surfaces downstream as a missing knob
// file, which fails the run closed.
func enableControllers(dir string, ctrls []string) {
	if len(ctrls) == 0 {
		return
	}
	var b strings.Builder
	for i, c := range ctrls {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("+")
		b.WriteString(c)
	}
	_ = os.WriteFile(filepath.Join(dir, "cgroup.subtree_control"), []byte(b.String()), 0o644)
}

// killStragglers SIGKILLs every pid still in the cgroup, for kernels without
// cgroup.kill (< 5.14).
func killStragglers(dir string) {
	data, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if err != nil {
		return
	}
	for _, f := range strings.Fields(string(data)) {
		if pid, err := strconv.Atoi(f); err == nil {
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	}
}

func readCgVal(dir, file string) (string, bool) {
	data, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(data)), true
}

func readCgKey(dir, file, key string) string {
	data, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == key {
			return f[1]
		}
	}
	return ""
}
