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
