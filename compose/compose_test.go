package compose

import (
	"context"
	"testing"

	"github.com/interposed/core/enforcer"
	"github.com/interposed/core/policy"
	"github.com/interposed/core/seam"
	"github.com/interposed/core/seam/defaults"
)

func base() (enforcer.Enforcer, seam.PolicySource, seam.AuditSink) {
	p := &policy.Policy{}
	p.Normalize()
	return enforcer.NewNoop(),
		defaults.StaticPolicySource{Policy: p},
		defaults.NewOCSFSink(nil)
}

func TestTiers(t *testing.T) {
	e, pol, aud := base()
	id := defaults.AnonymousIdentity{}
	gate := defaults.AutoAllow{}
	mem := fakeMem{}

	if c := Core(e, pol, aud); c.Tier() != TierCore {
		t.Errorf("Core tier = %q", c.Tier())
	}
	if c := Duo(e, pol, aud, id); c.Tier() != TierDuo {
		t.Errorf("Duo tier = %q", c.Tier())
	}
	if c := Trio(e, pol, aud, id, gate); c.Tier() != TierTrio {
		t.Errorf("Trio tier = %q", c.Tier())
	}
	if c := Quattro(e, pol, aud, id, gate, mem); c.Tier() != TierQuattro {
		t.Errorf("Quattro tier = %q", c.Tier())
	}
}

// TestCoreIsFailClosed pins that the standalone core denies an "ask" with no
// human present (AutoDeny), never silently allows.
func TestCoreIsFailClosed(t *testing.T) {
	e, pol, aud := base()
	c := Core(e, pol, aud)
	d, err := c.Approval.Decide(context.Background(), seam.ApprovalRequest{Kind: enforcer.KindExec})
	if err != nil {
		t.Fatal(err)
	}
	if d != enforcer.DecisionDeny {
		t.Errorf("core approval = %q, want deny (fail-closed)", d)
	}
}

func TestValidateCatchesNil(t *testing.T) {
	e, pol, aud := base()
	c := Core(e, pol, aud)
	if err := c.Validate(); err != nil {
		t.Errorf("valid core rejected: %v", err)
	}
	c.Audit = nil
	if err := c.Validate(); err == nil {
		t.Error("nil audit sink not caught")
	}
	// quattro requires memory
	q := Trio(e, pol, aud, defaults.AnonymousIdentity{}, defaults.AutoAllow{})
	q.tier = TierQuattro
	if err := q.Validate(); err == nil {
		t.Error("quattro without memory not caught")
	}
}

type fakeMem struct{}

func (fakeMem) Export(context.Context, string) ([]byte, error) { return nil, nil }
func (fakeMem) Import(context.Context, []byte) error           { return nil }
