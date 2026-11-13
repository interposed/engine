package runner

import (
	"fmt"
	"strconv"
	"strings"
)

// Rlimits are resource ceilings applied to the supervised process tree at spawn
// via setrlimit(2), inherited across the exec of the target. A zero field is
// unset. These are the basic POSIX rlimits; deeper controls (cgroup cpu/io/pids,
// rate limits) are a later tier. Processes (RLIMIT_NPROC) is counted per real-
// UID by the kernel, so it is a coarse cap on the whole uid, not this tree alone.
type Rlimits struct {
	CPUSeconds    uint64 // RLIMIT_CPU
	MemoryBytes   uint64 // RLIMIT_AS
	FileSizeBytes uint64 // RLIMIT_FSIZE
	OpenFiles     uint64 // RLIMIT_NOFILE
	Processes     uint64 // RLIMIT_NPROC (per-uid)
}

// Empty reports whether no limit is set.
func (r Rlimits) Empty() bool { return r == Rlimits{} }

// limitsEnv carries the encoded limits to the re-exec trampoline, the only
// channel the stub has to the limits before it execs the target.
const limitsEnv = "INTERPOSED_LIMITS"

// encode renders the limits as a compact env value.
func (r Rlimits) encode() string {
	return fmt.Sprintf("cpu=%d,as=%d,fsize=%d,nofile=%d,nproc=%d",
		r.CPUSeconds, r.MemoryBytes, r.FileSizeBytes, r.OpenFiles, r.Processes)
}

// decodeRlimits parses what encode produced. Unknown keys and bad numbers are
// ignored (a zero/absent value just means "unset"), so a malformed env can only
// under-apply a limit, never invent one.
func decodeRlimits(s string) Rlimits {
	var r Rlimits
	for _, kv := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			continue
		}
		switch k {
		case "cpu":
			r.CPUSeconds = n
		case "as":
			r.MemoryBytes = n
		case "fsize":
			r.FileSizeBytes = n
		case "nofile":
			r.OpenFiles = n
		case "nproc":
			r.Processes = n
		}
	}
	return r
}
