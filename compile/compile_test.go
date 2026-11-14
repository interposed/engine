//go:build unix

package compile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// TestCompileResolvesExecToInode pins A1: an exec path rule becomes an
// inode-keyed allow entry, so the kernel matches on identity, not the path.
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
	// the allowed tool must be present as AllowExec under its real inode.
	var st = statFileID(t, bin)
	if me.Verdicts[st]&AllowExec == 0 {
		t.Errorf("tool not allowed-exec by inode; entries=%v", me.Verdicts)
	}
	// the banned file must be denied by inode.
	bst := statFileID(t, banned)
	if me.Verdicts[bst]&Denied == 0 {
		t.Errorf("banned not denied by inode")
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
	if me.Verdicts[enforcer.FileID{Dev: 7, Ino: 99}]&AllowExec == 0 {
		t.Errorf("inline inode not allowed")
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

// TestCompilePathScopedDenyStaysOutOfKernelMaps pins the layering: a deny
// scoped to a URL path must not be compiled into the kernel's egress rules
// (it would close the whole host and the allowed sibling paths with it); a
// path-scoped allow IS compiled, as the host allow it implies.
func TestCompilePathScopedDenyStaysOutOfKernelMaps(t *testing.T) {
	p := &policy.Policy{Egress: []policy.EgressRule{
		{Action: policy.Deny, Host: "api.example.com", Path: "/admin/*"},
		{Action: policy.Allow, Host: "api.example.com", Path: "/v0/*"},
		{Action: policy.Deny, Host: "evil.example.com"},
	}}
	p.Normalize()
	me, err := Compile(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(me.EgressRules) != 2 {
		t.Fatalf("got %d kernel egress rules, want 2 (path-scoped deny excluded): %+v", len(me.EgressRules), me.EgressRules)
	}
	if me.EgressRules[0].Host != "evil.example.com" || me.EgressRules[0].Action != policy.Deny {
		t.Errorf("rule 0 = %+v, want the whole-host deny first", me.EgressRules[0])
	}
	if me.EgressRules[1].Host != "api.example.com" || me.EgressRules[1].Action != policy.Allow {
		t.Errorf("rule 1 = %+v, want the path-scoped allow (as a host allow)", me.EgressRules[1])
	}
}

// TestCompileFileRulesAndDefault pins that file rules and the file-write
// default reach MapEntries (the loader's path LPM input), with quarantine
// passing through as a rule (the loader programs it as protected).
func TestCompileFileRulesAndDefault(t *testing.T) {
	p := &policy.Policy{
		Defaults: policy.Defaults{FileWrite: policy.Deny},
		File: []policy.FileRule{
			{Action: policy.Allow, Path: "/work"},
			{Action: policy.Quarantine, Path: "/work/.git"},
		},
	}
	p.Normalize()
	me, err := Compile(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if me.DefaultFileWrite != 2 {
		t.Errorf("DefaultFileWrite = %d, want 2 (deny)", me.DefaultFileWrite)
	}
	if len(me.FileRules) != 2 {
		t.Fatalf("got %d file rules, want 2", len(me.FileRules))
	}
	allowP := &policy.Policy{Defaults: policy.Defaults{FileWrite: policy.Allow}}
	allowP.Normalize()
	me2, err := Compile(allowP, nil)
	if err != nil {
		t.Fatal(err)
	}
	if me2.DefaultFileWrite != 1 {
		t.Errorf("DefaultFileWrite = %d, want 1 (allow)", me2.DefaultFileWrite)
	}
}

// TestCompileQuarantineEgress pins the kernel side of quarantine: a host-,
// IP-, or CIDR-level quarantine rule passes into EgressRules (the loader
// programs it as verdict 3: held, openable only by a scoped preauth grant),
// while a path-scoped quarantine stays out of the kernel maps like a
// path-scoped deny - the kernel cannot see paths, so holding the whole host
// would hold allowed siblings too; DecideURL enforces it instead.
func TestCompileQuarantineEgress(t *testing.T) {
	p := &policy.Policy{
		Egress: []policy.EgressRule{
			{Action: policy.Quarantine, Host: "held.example.com"},
			{Action: policy.Quarantine, CIDR: "10.7.0.0/16"},
			{Action: policy.Quarantine, Host: "api.example.com", Path: "/admin/*"},
			{Action: policy.Allow, Host: "api.example.com"},
		},
	}
	p.Normalize()
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	me, err := Compile(p, func(string) (enforcer.FileID, error) { return enforcer.FileID{}, nil })
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	var quar, pathQuar int
	for _, r := range me.EgressRules {
		if r.Action == policy.Quarantine {
			quar++
			if r.Path != "" {
				pathQuar++
			}
		}
	}
	if quar != 2 {
		t.Errorf("got %d quarantine kernel rules, want 2 (host + CIDR): %+v", quar, me.EgressRules)
	}
	if pathQuar != 0 {
		t.Errorf("a path-scoped quarantine must stay out of the kernel maps: %+v", me.EgressRules)
	}
}

// TestCompileSealsConcreteFileDenyInode pins that a concrete file deny rule also
// seals the inode (ID_WRITE_DENIED / WriteDenied), so its protection follows the
// inode through a hardlink or an ancestor rename; a subtree rule stays path-keyed.
func TestCompileSealsConcreteFileDenyInode(t *testing.T) {
	dir := t.TempDir()
	f := dir + "/secret"
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &policy.Policy{File: []policy.FileRule{
		{Action: policy.Deny, Path: f},             // concrete file -> sealed
		{Action: policy.Deny, Path: dir + "/sub/"}, // subtree -> path only
	}}
	p.Normalize()
	me, err := Compile(p, StatResolver)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	id, _ := StatResolver(f)
	if me.Verdicts[id]&WriteDenied == 0 {
		t.Errorf("concrete file deny did not seal the inode: verdict=%d", me.Verdicts[id])
	}
	// the subtree rule resolves to a dir; it must not seal a stray inode with WriteDenied
	for vid, bits := range me.Verdicts {
		if vid != id && bits&WriteDenied != 0 {
			t.Errorf("unexpected WriteDenied seal on %+v", vid)
		}
	}
}

// TestCompileReportsPathScopedEgress pins that a path-scoped deny/quarantine is
// reported in UnenforcedEgress (so the runtime can warn) rather than silently
// dropped, and does not enter the kernel egress set.
func TestCompileReportsPathScopedEgress(t *testing.T) {
	p := &policy.Policy{Egress: []policy.EgressRule{
		{Action: policy.Deny, Host: "example.com", Path: "/admin"},
		{Action: policy.Allow, Host: "api.example.com"},
	}}
	p.Normalize()
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	me, err := Compile(p, func(string) (enforcer.FileID, error) { return enforcer.FileID{}, nil })
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(me.UnenforcedEgress) != 1 || me.UnenforcedEgress[0].Path != "/admin" {
		t.Errorf("path-scoped deny not reported: %+v", me.UnenforcedEgress)
	}
	for _, r := range me.EgressRules {
		if r.Path != "" {
			t.Errorf("path-scoped rule leaked into the kernel set: %+v", r)
		}
	}
}

// A file rule marked confidential seals ReadDenied on its inode, independent of
// its Action: an allow+confidential file is read-denied but not write-denied, a
// plain deny file is write-denied but not read-denied.
func TestCompileConfidentialSealsReadDenied(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeonly := filepath.Join(dir, "wo")
	if err := os.WriteFile(writeonly, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &policy.Policy{File: []policy.FileRule{
		{Action: policy.Allow, Path: secret, Confidential: true},
		{Action: policy.Deny, Path: writeonly},
	}}
	p.Normalize()
	me, err := Compile(p, StatResolver)
	if err != nil {
		t.Fatal(err)
	}
	sid := statFileID(t, secret)
	if me.Verdicts[sid]&ReadDenied == 0 {
		t.Errorf("confidential file not sealed ReadDenied; got %#x", me.Verdicts[sid])
	}
	if me.Verdicts[sid]&WriteDenied != 0 {
		t.Errorf("confidential allow file wrongly WriteDenied; got %#x", me.Verdicts[sid])
	}
	wid := statFileID(t, writeonly)
	if me.Verdicts[wid]&WriteDenied == 0 {
		t.Errorf("deny file not WriteDenied; got %#x", me.Verdicts[wid])
	}
	if me.Verdicts[wid]&ReadDenied != 0 {
		t.Errorf("non-confidential deny file wrongly ReadDenied; got %#x", me.Verdicts[wid])
	}
}

// TestCompileHardensQuarantineUnderGuard pins the run-5 fix for the
// guard-vs-kernel divergence: under guard posture no rule may compile to the
// grant-openable quarantine form - egress and file quarantines become written
// denies, and an inode-resolved exec quarantine becomes a Denied verdict -
// so the kernel enforces the same hard deny the hardened Decide* verdicts
// answer, with no held state a preauth grant could open.
func TestCompileHardensQuarantineUnderGuard(t *testing.T) {
	dir := t.TempDir()
	bin := dir + "/tool"
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := &policy.Policy{
		Posture: policy.Guard,
		Egress:  []policy.EgressRule{{Action: policy.Quarantine, Host: "staging.example.com"}},
		File:    []policy.FileRule{{Action: policy.Quarantine, Path: "/work/held"}},
		Exec:    []policy.ExecRule{{Action: policy.Quarantine, Path: bin}},
	}
	p.Normalize()
	me, err := Compile(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range me.EgressRules {
		if r.Action == policy.Quarantine {
			t.Errorf("guard egress rule compiled as quarantine (grant-openable hold): %+v", r)
		}
	}
	denySeen := false
	for _, r := range me.EgressRules {
		if r.Action == policy.Deny && r.Host == "staging.example.com" {
			denySeen = true
		}
	}
	if !denySeen {
		t.Error("guard egress quarantine must compile as a written deny")
	}
	for _, r := range me.FileRules {
		if r.Action == policy.Quarantine {
			t.Errorf("guard file rule compiled as quarantine: %+v", r)
		}
	}
	denied := false
	for _, bits := range me.Verdicts {
		if bits&Denied != 0 {
			denied = true
		}
	}
	if !denied {
		t.Error("guard exec quarantine on a resolved inode must compile as Denied")
	}

	// Enforce posture control: the same policy keeps its holds.
	p2 := &policy.Policy{
		Posture: policy.Enforce,
		Egress:  []policy.EgressRule{{Action: policy.Quarantine, Host: "staging.example.com"}},
	}
	p2.Normalize()
	me2, err := Compile(p2, nil)
	if err != nil {
		t.Fatal(err)
	}
	held := false
	for _, r := range me2.EgressRules {
		if r.Action == policy.Quarantine {
			held = true
		}
	}
	if !held {
		t.Error("enforce posture must keep the quarantine hold form")
	}
}
