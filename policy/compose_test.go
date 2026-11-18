package policy

import "testing"

func TestActionStricterOrdersByBlocking(t *testing.T) {
	// Deny blocks more than Quarantine, which blocks more than Allow.
	cases := []struct {
		a, b   Action
		strict bool
	}{
		{Deny, Quarantine, true},
		{Deny, Allow, true},
		{Quarantine, Allow, true},
		{Allow, Deny, false},
		{Quarantine, Deny, false},
		{Allow, Quarantine, false},
		{Deny, Deny, false},   // equal is not stricter
		{Allow, Allow, false}, //
	}
	for _, c := range cases {
		if got := ActionStricter(c.a, c.b); got != c.strict {
			t.Errorf("ActionStricter(%s,%s)=%v want %v", c.a, c.b, got, c.strict)
		}
	}
}

func TestStricterPostureBindsBlocking(t *testing.T) {
	// A Guard supervisor must bind an Observe subagent (and vice-versa the result
	// is Guard either way).
	if got := StricterPosture(Observe, Guard); got != Guard {
		t.Errorf("StricterPosture(observe,guard)=%s want guard", got)
	}
	if got := StricterPosture(Guard, Observe); got != Guard {
		t.Errorf("StricterPosture(guard,observe)=%s want guard", got)
	}
	if got := StricterPosture(Enforce, Observe); got != Enforce {
		t.Errorf("StricterPosture(enforce,observe)=%s want enforce", got)
	}
	if got := StricterPosture(Guard, Enforce); got != Guard {
		t.Errorf("StricterPosture(guard,enforce)=%s want guard", got)
	}
}
