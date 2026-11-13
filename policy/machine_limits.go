package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// DefaultMachineLimitsPath is the central, machine-level limits file. An operator
// drops it once on a box and every `interposed run` picks up its ceilings; it is
// absent by default, so machine limits are OFF unless the operator opts in. This
// is the per-invocation-CLI analog of a daemon config set at start, and the seam
// the platform's machine-wide limits toggle wires into (orthogonal to any single
// policy, like the machine-wide audit toggle).
const DefaultMachineLimitsPath = "/etc/interposed/limits.yaml"

// LoadMachineLimits reads the machine-level limits file. The file carries the
// same fields as a policy `limits:` block. An absent default file (required
// false) means machine limits are off, returned as (nil, nil) so the caller runs
// with policy limits alone. A file requested explicitly (required true) that is
// missing is an error: the operator asked for a ceiling and must not get none.
// A present-but-unreadable or malformed file is always an error - a machine
// guardrail is fail-closed, never silently dropped. A present-but-empty file is
// off. Decoding is strict (KnownFields), so a typo cannot quietly erase a cap.
func LoadMachineLimits(path string, required bool) (*Limits, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && !required {
			return nil, nil // absent default file: machine limits off
		}
		return nil, fmt.Errorf("machine limits: read %s: %w", path, err)
	}
	var l Limits
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&l); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("machine limits: parse %s: %w", path, err)
	}
	if l == (Limits{}) {
		return nil, nil // present but empty: off
	}
	return &l, nil
}

// TightenLimits combines a machine-level ceiling with a policy's own limits. The
// machine value is a ceiling: a policy may lower it (a stricter per-agent cap)
// but never raise it. For each field the stricter (lower, non-zero) of the two
// wins; a zero field is unset ("no cap") and yields to the other. A nil machine
// ceiling leaves the policy limits untouched (machine limits off); nil policy
// limits leave the machine ceiling as-is. The result is applied to the tree.
func TightenLimits(machine, pol *Limits) *Limits {
	if machine == nil {
		return pol
	}
	if pol == nil {
		return machine
	}
	return &Limits{
		CPUSeconds:     tighten(machine.CPUSeconds, pol.CPUSeconds),
		MemoryBytes:    tighten(machine.MemoryBytes, pol.MemoryBytes),
		FileSizeBytes:  tighten(machine.FileSizeBytes, pol.FileSizeBytes),
		OpenFiles:      tighten(machine.OpenFiles, pol.OpenFiles),
		Processes:      tighten(machine.Processes, pol.Processes),
		MemoryMaxBytes: tighten(machine.MemoryMaxBytes, pol.MemoryMaxBytes),
		PidsMax:        tighten(machine.PidsMax, pol.PidsMax),
		CPUPercent:     uint32(tighten(uint64(machine.CPUPercent), uint64(pol.CPUPercent))),
	}
}

// tighten returns the stricter of a machine ceiling and a policy value. Zero is
// "unset / no cap" and yields to the other; when both are set the lower wins, so
// a policy can only tighten below the machine ceiling. Lower is stricter for all
// five limits (less CPU, memory, file size, open files, processes).
func tighten(machine, pol uint64) uint64 {
	switch {
	case machine == 0:
		return pol
	case pol == 0:
		return machine
	case pol < machine:
		return pol
	default:
		return machine
	}
}
