package policy

import (
	"net"
	"testing"

	"github.com/interposed/core/enforcer"
)

// TestNormalizeNeverAllows pins that an empty policy fills to safe defaults, not
// allow. A terse or partial file must still deny by default.
func TestNormalizeNeverAllows(t *testing.T) {
	p := &Policy{}
	p.Normalize()
	if p.Posture != Enforce {
		t.Errorf("posture = %q, want enforce", p.Posture)
	}
	if p.Defaults.Egress != Deny {
		t.Errorf("default egress = %q, want deny", p.Defaults.Egress)
	}
	if p.Defaults.FileWrite != Deny {
		t.Errorf("default file_write = %q, want deny", p.Defaults.FileWrite)
	}
	if p.Defaults.Exec != Quarantine {
		t.Errorf("default exec = %q, want quarantine", p.Defaults.Exec)
	}
}

// TestDecideEgressDenyBeforeAllow pins that a deny rule cannot be shadowed by a
// later allow, mirroring the kernel floor.
func TestDecideEgressDenyBeforeAllow(t *testing.T) {
	p := &Policy{
		Egress: []EgressRule{
			{Action: Allow, CIDR: "10.0.0.0/8"},
			{Action: Deny, CIDR: "10.1.2.3/32"},
		},
	}
	p.Normalize()
	if a, _ := p.DecideEgress(net.ParseIP("10.1.2.3"), 443, ""); a != Deny {
		t.Errorf("10.1.2.3 = %q, want deny (deny must win over the broader allow)", a)
	}
	if a, _ := p.DecideEgress(net.ParseIP("10.9.9.9"), 443, ""); a != Allow {
		t.Errorf("10.9.9.9 = %q, want allow", a)
	}
	if a, _ := p.DecideEgress(net.ParseIP("8.8.8.8"), 443, ""); a != Deny {
		t.Errorf("8.8.8.8 = %q, want deny (default)", a)
	}
}

// TestEgressMetadataDeny pins the cloud metadata address stays denied even with
// a broad allow, the classic SSRF floor.
func TestEgressMetadataDeny(t *testing.T) {
	p := &Policy{Defaults: Defaults{Egress: Allow}, Egress: []EgressRule{
		{Action: Deny, CIDR: "169.254.169.254/32"},
	}}
	p.Normalize()
	if a, _ := p.DecideEgress(net.ParseIP("169.254.169.254"), 80, "metadata"); a != Deny {
		t.Fatalf("metadata = %q, want deny", a)
	}
}

func TestEgressHostWildcard(t *testing.T) {
	p := &Policy{Egress: []EgressRule{{Action: Allow, Host: "*.anthropic.com"}}}
	p.Normalize()
	cases := map[string]Action{
		"api.anthropic.com": Allow,
		"anthropic.com":     Deny, // "*." requires at least one leading label
		"evil.com":          Deny,
		"xanthropic.com":    Deny,
	}
	for host, want := range cases {
		if a, _ := p.DecideEgress(nil, 443, host); a != want {
			t.Errorf("host %q = %q, want %q", host, a, want)
		}
	}
}

// TestDecideExecInodeWins pins A1: an inode rule authoritatively matches
// regardless of the path label, and an inode allow beats a path deny.
func TestDecideExecInodeWins(t *testing.T) {
	p := &Policy{Exec: []ExecRule{
		{Action: Deny, Path: "/usr/bin/git"},
		{Action: Allow, Dev: 42, Ino: 1001}, // same binary by identity
	}}
	p.Normalize()
	id := enforcer.FileID{Dev: 42, Ino: 1001}
	if a, _ := p.DecideExec(id, "/usr/bin/git"); a != Allow {
		t.Errorf("inode allow should win over path deny, got %q", a)
	}
	// A different inode at the same path falls to the path rule.
	other := enforcer.FileID{Dev: 42, Ino: 2002}
	if a, _ := p.DecideExec(other, "/usr/bin/git"); a != Deny {
		t.Errorf("path deny should apply to a different inode, got %q", a)
	}
}

// TestDecideExecUnlinkedDenied pins A1: a binary with no stable on-disk identity
// (memfd / deleted) is denied unless its path is explicitly allowed.
func TestDecideExecUnlinkedDenied(t *testing.T) {
	p := &Policy{Defaults: Defaults{Exec: Allow}} // even with a permissive default
	p.Normalize()
	if a, _ := p.DecideExec(enforcer.FileID{}, "/proc/self/fd/3"); a != Deny {
		t.Errorf("unlinked exec = %q, want deny even under allow-default", a)
	}
	p2 := &Policy{Exec: []ExecRule{{Action: Allow, Path: "/memfd:x"}}}
	p2.Normalize()
	if a, _ := p2.DecideExec(enforcer.FileID{}, "/memfd:x"); a != Allow {
		t.Errorf("explicit unlinked-path allow = %q, want allow", a)
	}
}

func TestDecideFileWriteProtectedSubtree(t *testing.T) {
	p := &Policy{File: []FileRule{{Action: Deny, Path: "/etc"}}}
	p.Normalize()
	if a, _ := p.DecideFileWrite("/etc/shadow"); a != Deny {
		t.Errorf("/etc/shadow = %q, want deny", a)
	}
	if a, _ := p.DecideFileWrite("/etcother"); a != Deny {
		// not under /etc/, falls to default (deny) — but must NOT match the subtree
		if a != p.Defaults.FileWrite {
			t.Errorf("/etcother matched subtree incorrectly")
		}
	}
	if a, _ := p.DecideFileWrite("/home/u/x"); a != p.Defaults.FileWrite {
		t.Errorf("/home/u/x = %q, want default", a)
	}
}

func TestValidateRejects(t *testing.T) {
	bad := []*Policy{
		{Posture: "sometimes"},
		{Egress: []EgressRule{{Action: Allow, Host: "x", CIDR: "1.2.3.0/24"}}},
		{Egress: []EgressRule{{Action: "maybe", CIDR: "1.2.3.0/24"}}},
		{Exec: []ExecRule{{Action: Allow}}}, // matches nothing
		{File: []FileRule{{Action: Deny}}},  // empty path
	}
	for i, p := range bad {
		p.Posture = cmp(p.Posture, Enforce)
		if err := p.Validate(); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

// TestRoundTrip pins that a policy survives Marshal→Parse unchanged in verdicts.
func TestRoundTrip(t *testing.T) {
	src := `
version: 1
name: agent-default
posture: enforce
defaults:
  exec: quarantine
  egress: deny
egress:
  - {action: allow, host: "*.anthropic.com", port: 443}
  - {action: deny, cidr: "169.254.169.254/32"}
exec:
  - {action: allow, path: /usr/bin/git}
`
	p, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	p2, err := Parse(out)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if a, _ := p2.DecideEgress(net.ParseIP("169.254.169.254"), 80, "x"); a != Deny {
		t.Errorf("round-trip lost the metadata deny")
	}
	if a, _ := p2.DecideEgress(nil, 443, "api.anthropic.com"); a != Allow {
		t.Errorf("round-trip lost the host allow")
	}
}

func cmp[T comparable](v, dflt T) T {
	var zero T
	if v == zero {
		return dflt
	}
	return v
}
