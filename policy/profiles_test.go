package policy

import (
	"os"
	"path/filepath"
	"testing"
)

// TestShippedProfilesValid pins that every profile shipped in ../profiles loads,
// normalizes, and validates. A sample we publish must not be a config that would
// be rejected at runtime.
func TestShippedProfilesValid(t *testing.T) {
	dir := filepath.Join("..", "profiles")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read profiles dir: %v", err)
	}
	seen := 0
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		seen++
		p, err := Load(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Errorf("%s: %v", e.Name(), err)
			continue
		}
		if p.Name == "" {
			t.Errorf("%s: missing name", e.Name())
		}
	}
	if seen == 0 {
		t.Fatal("no shipped profiles found to validate")
	}
}

// Limits parse, and a profile inherits the base limits unless it sets its own.
func TestProfileLimitsInheritance(t *testing.T) {
	src := []byte(`
name: base
limits:
  cpu_seconds: 10
  open_files: 64
profiles:
  inherits:
    exec:
      - { action: allow, path: /usr/bin/python3 }
  overrides:
    limits:
      open_files: 8
    exec:
      - { action: allow, path: /usr/bin/python3 }
`)
	p, err := Parse(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Limits == nil || p.Limits.CPUSeconds != 10 || p.Limits.OpenFiles != 64 {
		t.Fatalf("base limits = %+v, want cpu=10 nofile=64", p.Limits)
	}
	// A profile that sets no limits inherits the base block verbatim.
	inh := p.Profile("inherits")
	if inh.Limits == nil || inh.Limits.CPUSeconds != 10 || inh.Limits.OpenFiles != 64 {
		t.Errorf("inheriting profile limits = %+v, want the base (cpu=10 nofile=64)", inh.Limits)
	}
	// A profile that sets its own limits keeps them (no merge: its block wins).
	ov := p.Profile("overrides")
	if ov.Limits == nil || ov.Limits.OpenFiles != 8 {
		t.Errorf("overriding profile nofile = %+v, want 8", ov.Limits)
	}
}
