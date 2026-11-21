package policy

import "testing"

// TestScopeDefaultsToMachine pins that an unset scope normalizes to machine, so
// a policy written before the level knob existed keeps the deployed daemon's
// prior machine-wide behavior rather than silently going passive.
func TestScopeDefaultsToMachine(t *testing.T) {
	p := &Policy{Name: "p", Posture: Enforce}
	p.Normalize()
	if p.Scope != ScopeMachine {
		t.Fatalf("empty scope normalized to %q, want %q", p.Scope, ScopeMachine)
	}
}

// TestScopeAgentPreserved pins that an explicit agent scope survives normalize
// (it must not be clobbered to the machine default).
func TestScopeAgentPreserved(t *testing.T) {
	p := &Policy{Name: "p", Posture: Enforce, Scope: ScopeAgent}
	p.Normalize()
	if p.Scope != ScopeAgent {
		t.Fatalf("agent scope became %q after normalize", p.Scope)
	}
}

// TestScopeInvalidRejected pins that a garbage scope fails validation rather
// than reaching the enforcer as a nonsense level.
func TestScopeInvalidRejected(t *testing.T) {
	p := &Policy{Name: "p", Posture: Enforce, Scope: Scope("fleet")}
	p.Defaults = Defaults{Exec: Allow, FileWrite: Allow, Egress: Allow}
	if err := p.Validate(); err == nil {
		t.Fatal("invalid scope passed Validate, want error")
	}
}

// TestScopeProfileInherits pins that a profile with no scope of its own inherits
// the parent's level.
func TestScopeProfileInherits(t *testing.T) {
	p := &Policy{Name: "p", Posture: Enforce, Scope: ScopeAgent,
		Profiles: map[string]*Policy{"sub": {Name: "sub"}}}
	p.Normalize()
	if p.Profiles["sub"].Scope != ScopeAgent {
		t.Fatalf("profile scope %q did not inherit parent %q", p.Profiles["sub"].Scope, ScopeAgent)
	}
}
