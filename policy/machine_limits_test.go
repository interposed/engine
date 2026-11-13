package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTightenLimitsPolicyMayLowerCeilingNotRaise(t *testing.T) {
	machine := &Limits{MemoryBytes: 1 << 30, OpenFiles: 256, Processes: 128}
	pol := &Limits{MemoryBytes: 2 << 30 /* tries to raise */, OpenFiles: 64 /* lowers */, FileSizeBytes: 4096 /* machine unset */}

	got := TightenLimits(machine, pol)
	if got.MemoryBytes != 1<<30 {
		t.Errorf("policy raised the memory ceiling: got %d, want machine ceiling %d", got.MemoryBytes, 1<<30)
	}
	if got.OpenFiles != 64 {
		t.Errorf("policy lowered open files but got %d, want 64", got.OpenFiles)
	}
	if got.Processes != 128 {
		t.Errorf("machine-only processes cap dropped: got %d, want 128", got.Processes)
	}
	if got.FileSizeBytes != 4096 {
		t.Errorf("policy-only file-size cap dropped: got %d, want 4096", got.FileSizeBytes)
	}
}

func TestTightenLimitsCgroupFieldsAreCeilings(t *testing.T) {
	machine := &Limits{MemoryMaxBytes: 1 << 30, PidsMax: 128, CPUPercent: 50}
	pol := &Limits{MemoryMaxBytes: 2 << 30 /* raise: refused */, PidsMax: 16 /* lower: wins */, CPUPercent: 0 /* unset: machine stands */}

	got := TightenLimits(machine, pol)
	if got.MemoryMaxBytes != 1<<30 {
		t.Errorf("policy raised the cgroup memory ceiling: got %d, want %d", got.MemoryMaxBytes, 1<<30)
	}
	if got.PidsMax != 16 {
		t.Errorf("policy lowered pids_max but got %d, want 16", got.PidsMax)
	}
	if got.CPUPercent != 50 {
		t.Errorf("machine cpu_percent ceiling dropped: got %d, want 50", got.CPUPercent)
	}
}

func TestHasCgroup(t *testing.T) {
	if (&Limits{}).HasCgroup() {
		t.Error("empty limits should not report a cgroup tier")
	}
	if (&Limits{OpenFiles: 10}).HasCgroup() {
		t.Error("rlimit-only limits should not report a cgroup tier")
	}
	if !(&Limits{PidsMax: 8}).HasCgroup() {
		t.Error("a set pids_max should report a cgroup tier")
	}
	var nilLim *Limits
	if nilLim.HasCgroup() {
		t.Error("nil limits should not report a cgroup tier")
	}
}

func TestTightenLimitsNilArms(t *testing.T) {
	pol := &Limits{OpenFiles: 32}
	if got := TightenLimits(nil, pol); got != pol {
		t.Error("nil machine ceiling should leave policy limits untouched (machine off)")
	}
	machine := &Limits{OpenFiles: 32}
	if got := TightenLimits(machine, nil); got != machine {
		t.Error("nil policy limits should leave the machine ceiling as-is")
	}
	if got := TightenLimits(nil, nil); got != nil {
		t.Error("both nil should be nil (no limits at all)")
	}
}

func TestLoadMachineLimitsAbsentDefaultIsOff(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.yaml")
	got, err := LoadMachineLimits(missing, false)
	if err != nil {
		t.Fatalf("absent default file should be off, not an error: %v", err)
	}
	if got != nil {
		t.Errorf("absent default file should yield nil (off), got %+v", got)
	}
}

func TestLoadMachineLimitsExplicitMissingIsError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "asked-for.yaml")
	if _, err := LoadMachineLimits(missing, true); err == nil {
		t.Error("an explicitly requested machine-limits file that is missing must error, not silently run uncapped")
	}
}

func TestLoadMachineLimitsEmptyIsOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(path, []byte("\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadMachineLimits(path, true)
	if err != nil {
		t.Fatalf("empty file: %v", err)
	}
	if got != nil {
		t.Errorf("present-but-empty file should be off, got %+v", got)
	}
}

func TestLoadMachineLimitsParsesFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.yaml")
	if err := os.WriteFile(path, []byte("memory_bytes: 536870912\nopen_files: 128\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadMachineLimits(path, true)
	if err != nil {
		t.Fatalf("valid file: %v", err)
	}
	if got == nil || got.MemoryBytes != 536870912 || got.OpenFiles != 128 {
		t.Errorf("parsed machine limits = %+v, want memory=536870912 open_files=128", got)
	}
}

func TestLoadMachineLimitsRejectsUnknownKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "typo.yaml")
	// A typo must error, not silently drop the intended cap (strict decoding).
	if err := os.WriteFile(path, []byte("open_fils: 128\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMachineLimits(path, true); err == nil {
		t.Error("an unknown/misspelled key must be an error, not a silently dropped cap")
	}
}
