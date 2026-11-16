// Package compose assembles the enforcer with its four seams into a running
// Composition, and names the two composition states the project talks about:
// enforcer (the engine alone) and core (the combo). They are not separate
// repos or binaries; they are which pieces are wired in.
//
//	enforcer   engine alone                   identity: anonymous   consent: fail-closed
//	core       + aauth identity + human gate  identity: resolver    consent: gate
//	           (optionally + memory, for durable agent continuity)
//
// There is deliberately no "engine + consent gate but no identity" state: a
// consent ceremony needs to know who is asking, so Core takes the identity
// resolver and the gate together. An identity-without-ceremony composition is
// Core with the fail-closed AutoDeny gate.
package compose

import (
	"fmt"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/seam"
	"github.com/interposed/engine/seam/defaults"
)

// State names a composition state.
type State string

const (
	StateEnforcer State = "enforcer"    // the engine alone
	StateCore     State = "core"        // engine + identity + consent: the combo
	StateCoreMem  State = "core+memory" // core + durable agent memory
)

// Composition is the enforcer plus its wired seams. Build one with Enforcer
// (the engine alone) or Core (the combo); the required seams must be non-nil.
type Composition struct {
	Enforcer enforcer.Enforcer
	Policy   seam.PolicySource
	Audit    seam.AuditSink
	Identity seam.IdentityResolver
	Approval seam.ApprovalGate
	Memory   seam.Memory            // nil unless WithMemory was called
	Agents   seam.AgentPolicySource // nil unless the agent-managed posture is in use

	state State
}

// State reports which composition state this is.
func (c *Composition) State() State { return c.state }

// Enforcer wires the engine with a policy source and an audit sink only.
// Identity is anonymous (unverified pid) and consent is fail-closed (AutoDeny):
// a mutating action that policy routes to "ask" is denied, because no human is
// present. This is the standalone open enforcer, importable on its own.
func Enforcer(e enforcer.Enforcer, pol seam.PolicySource, audit seam.AuditSink) *Composition {
	return &Composition{
		Enforcer: e,
		Policy:   pol,
		Audit:    audit,
		Identity: defaults.AnonymousIdentity{},
		Approval: defaults.AutoDeny{},
		state:    StateEnforcer,
	}
}

// Core wires the combo: the engine, verified identity (the reference
// implementation is aauth-go), and consent (the reference implementation is the
// human gate). An "ask" action is decided by a ceremony that knows who is
// asking. For identity without a ceremony, pass defaults.AutoDeny as the gate.
func Core(e enforcer.Enforcer, pol seam.PolicySource, audit seam.AuditSink, id seam.IdentityResolver, gate seam.ApprovalGate) *Composition {
	c := Enforcer(e, pol, audit)
	c.Identity = id
	c.Approval = gate
	c.state = StateCore
	return c
}

// WithMemory adds durable agent memory/continuity to a core composition and
// returns it.
func (c *Composition) WithMemory(mem seam.Memory) *Composition {
	c.Memory = mem
	c.state = StateCoreMem
	return c
}

// Validate reports the first wiring problem. Every composition needs an
// enforcer, a policy source, an audit sink, an identity resolver, and an
// approval gate (the defaults satisfy the last two for the engine-alone state);
// the memory state also needs its memory.
func (c *Composition) Validate() error {
	switch {
	case c.Enforcer == nil:
		return fmt.Errorf("compose %s: nil enforcer", c.state)
	case c.Policy == nil:
		return fmt.Errorf("compose %s: nil policy source", c.state)
	case c.Audit == nil:
		return fmt.Errorf("compose %s: nil audit sink", c.state)
	case c.Identity == nil:
		return fmt.Errorf("compose %s: nil identity resolver", c.state)
	case c.Approval == nil:
		return fmt.Errorf("compose %s: nil approval gate", c.state)
	case c.state == StateCoreMem && c.Memory == nil:
		return fmt.Errorf("compose %s: nil memory", c.state)
	}
	return nil
}
