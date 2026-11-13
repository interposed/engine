//go:build unix

package runner

// CgroupLimits are the cgroup v2 resource ceilings for a run: a real memory
// ceiling that OOM-kills, a per-tree process cap, and CPU bandwidth. They are
// applied per run via a transient cgroup the supervisor creates and joins the
// tree into before it execs; see docs/CGROUP-LIMITS.md. Zero fields are unset.
// Unlike the rlimit tier, these are per-tree and accurate, and they require a
// cgroup v2 host (fail-closed if one knob is set and cgroup v2 is unavailable).
type CgroupLimits struct {
	MemoryMaxBytes uint64 // memory.max
	PidsMax        uint64 // pids.max
	CPUPercent     uint32 // cpu.max, percent of one CPU
}

// Empty reports whether no cgroup limit is set.
func (c CgroupLimits) Empty() bool { return c == CgroupLimits{} }

// cgroupEnv signals the re-exec trampoline to enter a new cgroup namespace just
// before exec - after the supervisor has joined it into the run cgroup - so the
// tree sees its own cgroup as the namespace root and the kernel refuses any
// attempt to migrate out to an ancestor cgroup (escaping the cap).
const cgroupEnv = "INTERPOSED_CGROUP"
