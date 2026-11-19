package policy

import "testing"

// TestDecideMemoryIsAnAllowList pins the core promise of a namespace grant: only
// a matching allow rule authorizes a write, an unmatched target defaults to deny
// (so an agent reaches only what the owner handed it), and a deny rule beats an
// allow of equal specificity.
func TestDecideMemoryIsAnAllowList(t *testing.T) {
	p := &Policy{Memory: []MemoryRule{
		{Action: Allow, Target: "mem0:alice"},
		{Action: Allow, Target: "turbopuffer:*"},
		{Action: Deny, Target: "turbopuffer:secrets"},
	}}
	cases := []struct {
		target string
		want   Action
	}{
		{"mem0:alice", Allow},         // exact grant
		{"mem0:bob", Deny},            // sibling namespace, never granted
		{"mem0:production", Deny},     // the confused-deputy target: refused
		{"turbopuffer:prod", Allow},   // covered by the provider wildcard
		{"turbopuffer:secrets", Deny}, // specific deny overrides the wildcard allow
		{"pinecone:anything", Deny},   // a provider with no grant at all
		{"", Deny},                    // empty target is never authorized
	}
	for _, c := range cases {
		if got, _ := p.DecideMemory(c.target); got != c.want {
			t.Errorf("DecideMemory(%q) = %q, want %q", c.target, got, c.want)
		}
	}
}

// TestDecideMemoryLongestLiteralWins proves a more specific grant outranks a
// broader one regardless of rule order, so "*" cannot drown out a targeted deny.
func TestDecideMemoryLongestLiteralWins(t *testing.T) {
	p := &Policy{Memory: []MemoryRule{
		{Action: Allow, Target: "*"},
		{Action: Deny, Target: "mem0:*"},
		{Action: Allow, Target: "mem0:safe"},
	}}
	if got, _ := p.DecideMemory("mem0:safe"); got != Allow {
		t.Fatalf("mem0:safe = %q, want allow (longest literal wins over the mem0:* deny)", got)
	}
	if got, _ := p.DecideMemory("mem0:other"); got != Deny {
		t.Fatalf("mem0:other = %q, want deny (mem0:* deny beats the catch-all allow)", got)
	}
	if got, _ := p.DecideMemory("other:x"); got != Allow {
		t.Fatalf("other:x = %q, want allow (falls through to \"*\")", got)
	}
}

// TestGovernsMemoryGatesEnforcement proves the back-compat seam: a policy with no
// memory section does not govern memory (so a daemon treats its targets as
// unverified, not refused), while one memory rule opts the agent into scoping.
func TestGovernsMemoryGatesEnforcement(t *testing.T) {
	if (&Policy{}).GovernsMemory() {
		t.Fatal("a policy with no memory section must not govern memory")
	}
	if !(&Policy{Memory: []MemoryRule{{Action: Allow, Target: "mem0:x"}}}).GovernsMemory() {
		t.Fatal("a policy with a memory rule must govern memory")
	}
	var nilp *Policy
	if nilp.GovernsMemory() {
		t.Fatal("a nil policy must not govern memory")
	}
}

// TestMemoryGrantParsesAndValidates proves the owner-signed per-agent YAML carries
// a memory section through Parse (strict unknown-field decoding included), and that
// malformed grants are rejected with a clear error rather than silently dropped.
func TestMemoryGrantParsesAndValidates(t *testing.T) {
	good := []byte(`version: 1
name: agent-a
posture: enforce
defaults:
  exec: quarantine
  file_write: deny
  egress: deny
memory:
  - action: allow
    target: mem0:alice
  - action: allow
    target: turbopuffer:*
`)
	p, err := Parse(good)
	if err != nil {
		t.Fatalf("parse good memory policy: %v", err)
	}
	if !p.GovernsMemory() || len(p.Memory) != 2 {
		t.Fatalf("parsed memory rules = %+v, want 2", p.Memory)
	}
	if got, _ := p.DecideMemory("mem0:alice"); got != Allow {
		t.Fatalf("round-tripped grant did not authorize mem0:alice: %q", got)
	}

	bad := map[string]string{
		"interior wildcard": "memory:\n  - action: allow\n    target: mem0:*:x\n",
		"empty target":      "memory:\n  - action: allow\n    target: \"\"\n",
		"quarantine action": "memory:\n  - action: quarantine\n    target: mem0:x\n",
	}
	base := "version: 1\nname: a\nposture: enforce\ndefaults:\n  exec: quarantine\n  file_write: deny\n  egress: deny\n"
	for name, frag := range bad {
		if _, err := Parse([]byte(base + frag)); err == nil {
			t.Errorf("%s: Parse should have rejected the policy, got nil error", name)
		}
	}
}
