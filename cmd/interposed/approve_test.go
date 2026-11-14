package main

import (
	"context"
	"strings"
	"testing"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/seam"
)

func decide(t *testing.T, input string) enforcer.Decision {
	t.Helper()
	g := newPromptGate(strings.NewReader(input), &strings.Builder{})
	d, err := g.Decide(context.Background(), seam.ApprovalRequest{
		Principal: seam.Anonymous(1234),
		Kind:      enforcer.KindExec,
		Target:    "/usr/bin/curl",
	})
	if err != nil {
		t.Fatalf("Decide: unexpected error %v", err)
	}
	return d
}

func TestPromptGateAllows(t *testing.T) {
	for _, in := range []string{"1\n", "y\n", "yes\n", "allow\n", "  1  \n", "A\n"} {
		if got := decide(t, in); got != enforcer.DecisionAllow {
			t.Errorf("input %q: got %v, want allow", in, got)
		}
	}
}

func TestPromptGateDenies(t *testing.T) {
	// Deny, anything unrecognized, and -- critically -- an empty line all deny.
	for _, in := range []string{"2\n", "n\n", "no\n", "deny\n", "\n", "nonsense\n"} {
		if got := decide(t, in); got != enforcer.DecisionDeny {
			t.Errorf("input %q: got %v, want deny", in, got)
		}
	}
}

func TestPromptGateEOFIsFailClosed(t *testing.T) {
	// No input at all (immediate EOF) must deny, never hang or allow.
	if got := decide(t, ""); got != enforcer.DecisionDeny {
		t.Errorf("EOF: got %v, want deny (fail-closed)", got)
	}
}

func TestPromptGateCancelledContextDenies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := newPromptGate(strings.NewReader("1\n"), &strings.Builder{})
	d, _ := g.Decide(ctx, seam.ApprovalRequest{Kind: enforcer.KindExec, Target: "/x"})
	if d != enforcer.DecisionDeny {
		t.Errorf("cancelled ctx: got %v, want deny", d)
	}
}
