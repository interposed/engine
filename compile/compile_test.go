//go:build unix

package compile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/interposed/core/enforcer"
	"github.com/interposed/core/policy"
)

// TestCompileResolvesExecToInode pins A1: an exec path rule becomes an
// inode-keyed trust entry, so the kernel matches on identity, not the path.
func TestCompileResolvesExecToInode(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "tool")
	if err := os.WriteFile(bin, []byte("#!/bin/true\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := &policy.Policy{Exec: []policy.ExecRule{
		{Action: policy.Allow, Path: bin},
		{Action: policy.Deny, Path: filepath.Join(dir, "banned")},
	}}
	p.Normalize()
	// create the banned file so it resolves to an inode.
	banned := filepath.Join(dir, "banned")
	if err := os.WriteFile(banned, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	me, err := Compile(p, StatResolver)
	if err != nil {
		t.Fatal(err)
	}
	// the allowed tool must be present as TrustExec under its real inode.
	var st = statFileID(t, bin)
	if me.TrustByID[st]&TrustExec == 0 {
		t.Errorf("tool not trusted-exec by inode; entries=%v", me.TrustByID)
	}
	// the banned file must be quarantined by inode.
	bst := statFileID(t, banned)
	if me.TrustByID[bst]&Quarantine == 0 {
		t.Errorf("banned not quarantined by inode")
	}
}

// TestCompileReportsMissingPaths pins that a typo'd exec path is reported in
// Unresolved, not silently dropped.
func TestCompileReportsMissingPaths(t *testing.T) {
	p := &policy.Policy{Exec: []policy.ExecRule{
		{Action: policy.Allow, Path: "/nonexistent/thing/xyz"},
	}}
	p.Normalize()
	me, err := Compile(p, StatResolver)
	if err != nil {
		t.Fatal(err)
	}
	if len(me.Unresolved) != 1 {
		t.Errorf("Unresolved = %v, want the missing path reported", me.Unresolved)
	}
}

// TestCompileEgressDenyFirst pins the loader is handed denies before allows.
func TestCompileEgressDenyFirst(t *testing.T) {
	p := &policy.Policy{Egress: []policy.EgressRule{
		{Action: policy.Allow, CIDR: "10.0.0.0/8"},
		{Action: policy.Deny, CIDR: "10.1.2.3/32"},
	}}
	p.Normalize()
	me, err := Compile(p, StatResolver)
	if err != nil {
		t.Fatal(err)
	}
	if len(me.EgressRules) != 2 || me.EgressRules[0].Action != policy.Deny {
		t.Errorf("deny must be first; got %+v", me.EgressRules)
	}
	if me.DefaultEgress != 2 {
		t.Errorf("default egress = %d, want 2 (deny)", me.DefaultEgress)
	}
}

// TestCompileInlineInode pins that an exec rule carrying dev/ino directly needs
// no filesystem resolution (for policies pinned to an identity).
func TestCompileInlineInode(t *testing.T) {
	p := &policy.Policy{Exec: []policy.ExecRule{{Action: policy.Allow, Dev: 7, Ino: 99}}}
	p.Normalize()
	me, err := Compile(p, func(string) (enforcer.FileID, error) {
		t.Fatal("resolver must not be called for an inline inode")
		return enforcer.FileID{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if me.TrustByID[enforcer.FileID{Dev: 7, Ino: 99}]&TrustExec == 0 {
		t.Errorf("inline inode not trusted")
	}
}

func statFileID(t *testing.T, path string) enforcer.FileID {
	t.Helper()
	id, err := StatResolver(path)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
