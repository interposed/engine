// Package compose assembles the enforcer with its four seams into a running
// Composition, and names the composition states the project talks about:
// core, duo, trio, quattro. They are not separate repos or binaries; they are
// which pieces are wired in.
//
//	core     enforcer alone        identity: anonymous   consent: fail-closed
//	duo      + aauth identity      identity: resolver     consent: fail-closed
//	trio     + human gate          identity: resolver     consent: gate
//	quattro  + memory              (trio) + continuity
//
// There is deliberately no "enforcer + human gate but no identity" state: a
// consent ceremony needs to know who is asking, so the human gate requires the
// identity seam. That is why duo is enforcer + identity, and the gate only
// appears at trio.
package compose

import (
	"fmt"

	"github.com/interposed/core/enforcer"
	"github.com/interposed/core/seam"
	"github.com/interposed/core/seam/defaults"
)

// Tier names a composition state.
type Tier string

const (
	TierCore    Tier = "core"
	TierDuo     Tier = "duo"
	TierTrio    Tier = "trio"
	TierQuattro Tier = "quattro"
)

// Composition is the enforcer plus its wired seams. Build one with a preset
// (Core/Duo/Trio/Quattro); the required seams for the tier must be non-nil.
type Composition struct {
	Enforcer enforcer.Enforcer
	Policy   seam.PolicySource
	Audit    seam.AuditSink
	Identity seam.IdentityResolver
	Approval seam.ApprovalGate
	Memory   seam.Memory // nil except at quattro

	tier Tier
}

// Tier reports which composition state this is.
func (c *Composition) Tier() Tier { return c.tier }

// Core wires the enforcer with a policy source and an audit sink only. Identity
// is anonymous (unverified pid) and consent is fail-closed (AutoDeny): a
// mutating action that policy routes to "ask" is denied, because no human is
// present. This is the standalone open enforcer.
func Core(e enforcer.Enforcer, pol seam.PolicySource, audit seam.AuditSink) *Composition {
	return &Composition{
		Enforcer: e,
		Policy:   pol,
		Audit:    audit,
		Identity: defaults.AnonymousIdentity{},
		Approval: defaults.AutoDeny{},
		tier:     TierCore,
	}
}

// Duo adds the identity seam (the reference implementation is aauth-go): actors
// are resolved to verified principals. Consent stays fail-closed.
func Duo(e enforcer.Enforcer, pol seam.PolicySource, audit seam.AuditSink, id seam.IdentityResolver) *Composition {
	c := Core(e, pol, audit)
	c.Identity = id
	c.tier = TierDuo
	return c
}

// Trio adds the human gate (the reference implementation is the hardware gate):
// an "ask" action is decided by a consent ceremony that knows who is asking.
func Trio(e enforcer.Enforcer, pol seam.PolicySource, audit seam.AuditSink, id seam.IdentityResolver, gate seam.ApprovalGate) *Composition {
	c := Duo(e, pol, audit, id)
	c.Approval = gate
	c.tier = TierTrio
	return c
}

// Quattro adds durable agent memory/continuity on top of trio.
func Quattro(e enforcer.Enforcer, pol seam.PolicySource, audit seam.AuditSink, id seam.IdentityResolver, gate seam.ApprovalGate, mem seam.Memory) *Composition {
	c := Trio(e, pol, audit, id, gate)
	c.Memory = mem
	c.tier = TierQuattro
	return c
}

// Validate reports the first wiring problem. Every tier needs an enforcer, a
// policy source, an audit sink, an identity resolver, and an approval gate
// (the defaults satisfy the last two at lower tiers); quattro also needs memory.
func (c *Composition) Validate() error {
	switch {
	case c.Enforcer == nil:
		return fmt.Errorf("compose %s: nil enforcer", c.tier)
	case c.Policy == nil:
		return fmt.Errorf("compose %s: nil policy source", c.tier)
	case c.Audit == nil:
		return fmt.Errorf("compose %s: nil audit sink", c.tier)
	case c.Identity == nil:
		return fmt.Errorf("compose %s: nil identity resolver", c.tier)
	case c.Approval == nil:
		return fmt.Errorf("compose %s: nil approval gate", c.tier)
	case c.tier == TierQuattro && c.Memory == nil:
		return fmt.Errorf("compose quattro: nil memory")
	}
	return nil
}
