// Package seam defines the four interfaces that make the enforcer pluggable:
// PolicySource (rules in), AuditSink (events out), IdentityResolver (who an
// actor is), and ApprovalGate (consent on a mutating action). The core enforcer
// depends only on these interfaces; the reference implementations (a file
// policy source, an OCSF sink, aauth-go identity, a human gate) are separable
// and injected by the composition layer. This is what lets a consumer take the
// enforcer alone, enforcer + identity, or the full three-piece stack.
package seam

import (
	"context"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// PolicySource provides the policy the enforcer applies and signals when it
// changes. A static source (a file read once) returns a nil channel from
// Changed; a live source (a signed roster pushed from a control plane) returns
// a channel that ticks on every update. The core never caches policy past a
// Changed signal, so freshness and revocation are the source's responsibility
// — a point the stack's own audit flagged as critical (a revoked admin's rules
// must stop being handed out here).
type PolicySource interface {
	// Load returns the current policy snapshot. Called at startup and after
	// each Changed signal.
	Load(ctx context.Context) (*policy.Policy, error)
	// Changed signals that Load should be called again. May be nil for a
	// static source.
	Changed() <-chan struct{}
}

// AgentPolicySource resolves the policy that governs one agent principal under
// the agent-managed posture. It returns nil when the principal has no policy of
// its own - unenrolled, unverified, or enrolled without a policy - and the
// decider then applies the guard floor, so least privilege is the default and a
// mere identity grants nothing. Returning a policy for a principal is the one
// act that widens what that agent may do, which is why the source backing it is
// owner-signed.
type AgentPolicySource interface {
	AgentPolicyFor(pr Principal) *policy.Policy
}

// AgentChainSource is an optional extension of AgentPolicySource that exposes the
// whole supervision chain governing a principal, most-specific first: the agent's
// own (or nearest inherited) mandate, then each ancestor supervisor's mandate up
// to the root. The decider composes these most-restrictively so a subagent can
// never exceed any supervisor in its chain (enforcement-model INV-3, no-widen).
// A source that does not implement it is treated as a single-mandate chain of
// AgentPolicyFor(pr), preserving prior behavior.
type AgentChainSource interface {
	AgentPolicySource
	AgentChain(pr Principal) []*policy.Policy
}

// AuditSink receives every observed or gated event. Implementations must be
// safe for concurrent Emit and must not block the enforcer's hot path
// indefinitely (buffer or drop, never deadlock). The reference sink writes OCSF
// records; a platform sink ships a signed hash chain to a SIEM.
type AuditSink interface {
	Emit(ctx context.Context, ev *enforcer.Event) error
	Close() error
}

// Subject is what the enforcer knows about an actor at decision time, before it
// has a name. It carries the kernel-visible facts (pid, parent, binary) and an
// optional caller-supplied signed token (an AAuth request). An IdentityResolver
// turns this into a Principal. This unifies the two identity inputs the stack
// has today — the kernel event's pid and the cooperative request's signed
// claims — which currently resolve through separate, unjoined paths.
type Subject struct {
	PID        int
	PPID       int
	BinaryPath string
	// SignedToken is an optional AAuth-signed credential presented by a
	// cooperative caller. Empty for a bare kernel event.
	SignedToken []byte
	// Binding is an optional transport proof the token is bound to: for an AAuth
	// request, the signed *http.Request whose message signature proves the
	// caller holds the token's key. It is opaque to the engine (typed any so this
	// package imports no transport), and resolvers that do not need it ignore it.
	// A resolver that reads it must still verify it; a Binding is never itself
	// evidence of identity.
	Binding any
}

// Principal is a resolved actor identity. Kind is "person", "agent", or
// "unknown"; Parent is the parent agent id for a chained sub-agent (empty
// otherwise); Verified is true only when the identity was cryptographically
// established (a valid signature over SignedToken), not inferred from the pid.
type Principal struct {
	ID       string
	Kind     string
	Parent   string
	Verified bool
	Attrs    map[string]string
}

// Anonymous is the principal for an actor that could not be identified. It is
// the honest default: Kind "unknown", not Verified.
func Anonymous(pid int) Principal {
	return Principal{ID: "pid:" + itoa(pid), Kind: "unknown", Verified: false}
}

// IdentityResolver maps a Subject to a Principal. The reference implementation
// is aauth-go: a valid signed token yields a Verified agent principal with its
// parent chain; a bare pid yields an unverified principal. A resolver must
// never fabricate Verified=true without a checked signature.
type IdentityResolver interface {
	Resolve(ctx context.Context, s Subject) (Principal, error)
}

// ApprovalRequest is handed to an ApprovalGate before a mutating action that
// policy routed to "ask". It names who is acting, what they are about to do,
// and why the gate was reached.
type ApprovalRequest struct {
	Principal Principal
	Kind      enforcer.EventKind
	Target    string
	Reason    string
}

// ApprovalGate decides a mutating action that policy did not allow or deny
// outright. It may block for a human ceremony (a hardware-key tap); it must
// honor ctx cancellation and, on timeout or error, the caller treats the result
// as a deny (fail-closed). The reference implementation is the hardware human
// gate; the trivial implementations are AutoDeny (the fail-closed default when
// no human is present) and, for development only, AutoAllow.
type ApprovalGate interface {
	Decide(ctx context.Context, req ApprovalRequest) (enforcer.Decision, error)
}

// Memory is the optional fourth seam: durable, portable agent continuity
// (sealed memory, identity export/import). It is not required to run the
// enforcer and is present so the "quattro" composition is expressible; the
// reference implementation is deferred.
type Memory interface {
	// Export returns a sealed, portable snapshot for a principal.
	Export(ctx context.Context, principal string) ([]byte, error)
	// Import restores a sealed snapshot.
	Import(ctx context.Context, sealed []byte) error
}

// itoa is a tiny dependency-free int-to-string for Anonymous, to keep this
// package importable without strconv pulling in anything surprising.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
