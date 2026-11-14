package policy

import (
	"net"
	"strings"
	"testing"

	"github.com/interposed/engine/enforcer"
)

// guardFixture is one policy whose rules and defaults produce quarantine
// verdicts on every decision surface, parameterized by posture: the same file
// must mean "hold and ask" under enforce and "silent deny" under guard.
func guardFixture(ps Posture) *Policy {
	p := &Policy{
		Posture:  ps,
		Defaults: Defaults{Exec: Quarantine, FileWrite: Deny, Egress: Deny},
		Egress:   []EgressRule{{Action: Quarantine, Host: "staging.example.com"}},
		File:     []FileRule{{Action: Quarantine, Path: "/work/held"}},
	}
	p.Normalize()
	return p
}

// TestGuardPostureIsValid pins that "guard" parses and validates like the other
// two postures.
func TestGuardPostureIsValid(t *testing.T) {
	p, err := Parse([]byte("name: g\nposture: guard\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Posture != Guard {
		t.Fatalf("posture = %q, want guard", p.Posture)
	}
}

// TestGuardHardensEveryQuarantineSurfaceToDeny pins the whole point of the
// posture: anywhere enforce would hold pending approval, guard denies
// silently, because guard wires no approval plane. The enforce twin of each
// check pins that the hardening is posture-scoped, not a semantic change.
func TestGuardHardensEveryQuarantineSurfaceToDeny(t *testing.T) {
	g, e := guardFixture(Guard), guardFixture(Enforce)
	unknown := enforcer.FileID{Dev: 9, Ino: 9}

	if a, why := g.DecideExec(unknown, "/usr/bin/unknown"); a != Deny || !strings.Contains(why, "(guard)") {
		t.Errorf("guard exec default = %q (%q), want deny (guard)", a, why)
	}
	if a, _ := e.DecideExec(unknown, "/usr/bin/unknown"); a != Quarantine {
		t.Errorf("enforce exec default = %q, want quarantine", a)
	}

	if a, why := g.DecideEgress(nil, 443, "staging.example.com"); a != Deny || !strings.Contains(why, "(guard)") {
		t.Errorf("guard egress quarantine rule = %q (%q), want deny (guard)", a, why)
	}
	if a, _ := e.DecideEgress(nil, 443, "staging.example.com"); a != Quarantine {
		t.Errorf("enforce egress quarantine rule = %q, want quarantine", a)
	}

	if a, _ := g.DecideURL("https://staging.example.com/x"); a != Deny {
		t.Errorf("guard url quarantine rule should deny")
	}
	if a, _ := e.DecideURL("https://staging.example.com/x"); a != Quarantine {
		t.Errorf("enforce url quarantine rule should quarantine")
	}

	if a, _ := g.DecideFileWrite("/work/held/a.txt"); a != Deny {
		t.Errorf("guard quarantine subtree write should deny")
	}
	if a, _ := e.DecideFileWrite("/work/held/a.txt"); a != Quarantine {
		t.Errorf("enforce quarantine subtree write should quarantine")
	}

	// A relative path has no stable subtree identity: enforce holds it,
	// guard denies it - still fail-closed, never fail-open.
	if a, _ := g.DecideFileWrite("relative/path"); a != Deny {
		t.Errorf("guard relative write should deny")
	}
	if a, _ := g.DecideFileRead("relative/path"); a != Deny {
		t.Errorf("guard relative read should deny")
	}
}

// TestGuardNeverWeakensAllowOrDeny pins that guard touches only quarantine:
// explicit allows still allow and explicit denies still deny.
func TestGuardNeverWeakensAllowOrDeny(t *testing.T) {
	p := &Policy{
		Posture:  Guard,
		Defaults: Defaults{Exec: Allow, FileWrite: Deny, Egress: Deny},
		Egress:   []EgressRule{{Action: Allow, Host: "api.example.com"}},
	}
	p.Normalize()
	if a, _ := p.DecideEgress(nil, 443, "api.example.com"); a != Allow {
		t.Errorf("guard must not harden an explicit allow")
	}
	if a, _ := p.DecideEgress(net.ParseIP("8.8.8.8"), 53, ""); a != Deny {
		t.Errorf("guard keeps the deny default")
	}
	if a, _ := p.DecideExec(enforcer.FileID{Dev: 1, Ino: 1}, "/bin/tool"); a != Allow {
		t.Errorf("guard keeps an allow exec default for a known-identity binary")
	}
}

// TestProfilePostureGivesPerAgentGuard pins the layering: a base policy in
// enforce posture can carry a profile that flips to guard (per-agent guard
// under a machine-level enforce file), and a profile with no posture of its
// own inherits the base posture.
func TestProfilePostureGivesPerAgentGuard(t *testing.T) {
	p, err := Parse([]byte(`
name: layered
posture: enforce
profiles:
  agent:
    posture: guard
  plain:
    egress: [{action: deny, host: example.org}]
`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	unknown := enforcer.FileID{Dev: 9, Ino: 9}
	if a, _ := p.DecideExec(unknown, "/usr/bin/unknown"); a != Quarantine {
		t.Errorf("base enforce should quarantine the unknown")
	}
	if a, _ := p.Profile("agent").DecideExec(unknown, "/usr/bin/unknown"); a != Deny {
		t.Errorf("guard profile should deny the unknown")
	}
	if got := p.Profile("plain").Posture; got != Enforce {
		t.Errorf("profile without posture inherits %q, want enforce", got)
	}
}

// TestEffectiveExportsTheHardening pins the exported helper the compiler and
// run commands use: under guard a quarantine action reads as deny; every
// other posture/action pair is unchanged.
func TestEffectiveExportsTheHardening(t *testing.T) {
	g := &Policy{Posture: Guard}
	e := &Policy{Posture: Enforce}
	if g.Effective(Quarantine) != Deny {
		t.Error("guard must read quarantine as deny")
	}
	if g.Effective(Allow) != Allow || g.Effective(Deny) != Deny {
		t.Error("guard must not touch explicit allow/deny")
	}
	if e.Effective(Quarantine) != Quarantine {
		t.Error("enforce must keep quarantine")
	}
}
