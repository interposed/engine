package compose

import (
	"context"
	"testing"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
	"github.com/interposed/engine/seam"
	"github.com/interposed/engine/seam/defaults"
)

func base() (enforcer.Enforcer, seam.PolicySource, seam.AuditSink) {
	p := &policy.Policy{}
	p.Normalize()
	return enforcer.NewNoop(),
		defaults.StaticPolicySource{Policy: p},
		defaults.NewOCSFSink(nil)
}

func TestStates(t *testing.T) {
	e, pol, aud := base()
	id := defaults.AnonymousIdentity{}
	gate := defaults.AutoAllow{}

	if c := Enforcer(e, pol, aud); c.State() != StateEnforcer {
		t.Errorf("Enforcer state = %q", c.State())
	}
	if c := Core(e, pol, aud, id, gate); c.State() != StateCore {
		t.Errorf("Core state = %q", c.State())
	}
	if c := Core(e, pol, aud, id, gate).WithMemory(fakeMem{}); c.State() != StateCoreMem {
		t.Errorf("Core+memory state = %q", c.State())
	}
}

// TestEnforcerAloneIsFailClosed pins that the standalone engine denies an "ask"
// with no human present (AutoDeny), never silently allows.
func TestEnforcerAloneIsFailClosed(t *testing.T) {
	e, pol, aud := base()
	c := Enforcer(e, pol, aud)
	d, err := c.Approval.Decide(context.Background(), seam.ApprovalRequest{Kind: enforcer.KindExec})
	if err != nil {
		t.Fatal(err)
	}
	if d != enforcer.DecisionDeny {
		t.Errorf("enforcer-alone approval = %q, want deny (fail-closed)", d)
	}
}

func TestValidateCatchesNil(t *testing.T) {
	e, pol, aud := base()
	c := Enforcer(e, pol, aud)
	if err := c.Validate(); err != nil {
		t.Errorf("valid enforcer composition rejected: %v", err)
	}
	c.Audit = nil
	if err := c.Validate(); err == nil {
		t.Error("nil audit sink not caught")
	}
	// The memory state requires its memory.
	m := Core(e, pol, aud, defaults.AnonymousIdentity{}, defaults.AutoAllow{})
	m.state = StateCoreMem
	if err := m.Validate(); err == nil {
		t.Error("memory state without memory not caught")
	}
}

type fakeMem struct{}

func (fakeMem) Export(context.Context, string) ([]byte, error) { return nil, nil }
func (fakeMem) Import(context.Context, []byte) error           { return nil }
