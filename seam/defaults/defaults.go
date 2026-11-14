// Package defaults provides the trivial, dependency-free implementations of the
// four seams, so the enforcer runs standalone with no identity, no human gate,
// and a local policy file. They are the "core" composition's wiring. The real
// implementations (aauth-go identity, the hardware human gate, a SIEM sink, a
// signed-roster policy source) are separate modules injected over these.
package defaults

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
	"github.com/interposed/engine/seam"
)

// FilePolicySource loads a policy from a YAML file once, at startup. It is
// static: Changed returns nil, so the core reads it a single time. Hot reload
// and revocation-aware policy are a platform concern, deliberately not baked
// into the open default.
type FilePolicySource struct {
	Path string
}

func (f FilePolicySource) Load(ctx context.Context) (*policy.Policy, error) {
	return policy.Load(f.Path)
}
func (f FilePolicySource) Changed() <-chan struct{} { return nil }

// SignedFilePolicySource loads a policy file ONLY if a detached ed25519
// signature over its exact bytes verifies against PubPEM. A missing signature, a
// wrong key, or a policy altered after signing is a hard error, so the enforcer
// never runs on an unverified policy. SigPath defaults to Path + ".sig".
//
// This gives provenance (the policy is the one the key holder signed), not
// tamper-resistance: a hostile root can still ignore it. See policy.Verify and
// docs/SIGNING.md. It stays static like FilePolicySource; a live, revocation-
// aware signed roster is the platform's PolicySource.
type SignedFilePolicySource struct {
	Path    string
	SigPath string // default: Path + ".sig"
	PubPEM  []byte // the authority public key, PEM PKIX
}

func (s SignedFilePolicySource) Load(ctx context.Context) (*policy.Policy, error) {
	data, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", s.Path, err)
	}
	sigPath := s.SigPath
	if sigPath == "" {
		sigPath = s.Path + ".sig"
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, fmt.Errorf("policy: read signature %s: %w", sigPath, err)
	}
	if err := policy.Verify(data, sig, s.PubPEM); err != nil {
		return nil, err
	}
	return policy.Parse(data)
}
func (s SignedFilePolicySource) Changed() <-chan struct{} { return nil }

// StaticPolicySource serves an in-memory policy (for tests and embedding).
type StaticPolicySource struct{ Policy *policy.Policy }

func (s StaticPolicySource) Load(context.Context) (*policy.Policy, error) { return s.Policy, nil }
func (s StaticPolicySource) Changed() <-chan struct{}                     { return nil }

// OCSFSink writes one JSON object per event to an io.Writer (os.Stdout by
// default). The shape is a minimal OCSF-style record; a platform sink adds the
// signed hash chain and ships off-host. Writes are serialized by a mutex so it
// is safe for concurrent Emit.
type OCSFSink struct {
	mu sync.Mutex
	W  io.Writer
}

// NewOCSFSink returns a sink writing to w, or os.Stdout when w is nil.
func NewOCSFSink(w io.Writer) *OCSFSink {
	if w == nil {
		w = os.Stdout
	}
	return &OCSFSink{W: w}
}

// ocsfRecord is the minimal on-the-wire shape. class_uid 6003 is "Application
// Activity"; we keep a small, stable subset rather than the full schema.
type ocsfRecord struct {
	Time     int64    `json:"time"`
	Class    string   `json:"class"`
	Activity string   `json:"activity"`
	Decision string   `json:"decision"`
	PID      int      `json:"pid"`
	Process  string   `json:"process"`
	Target   string   `json:"target"`
	Dev      uint64   `json:"dev,omitempty"`
	Ino      uint64   `json:"ino,omitempty"`
	Args     []string `json:"args,omitempty"`
}

func (s *OCSFSink) Emit(ctx context.Context, ev *enforcer.Event) error {
	// Prefer the runtime's own disposition (allow/deny/quarantine/observe); fall
	// back to the raw WouldDeny flag for a backend event that was never
	// classified. An unclassified backend event exists only because the backend
	// refused (or, in observe posture, would have refused) the action - an
	// allowed action never emits - so the fallback must never claim "allow"
	// (audit finding core:audit-stream:nonexec-deny-labeled-allow, run-4).
	decision := string(ev.Disposition)
	if decision == "" {
		decision = "deny"
		if ev.WouldDeny {
			decision = "would-deny"
		}
	}
	rec := ocsfRecord{
		Time:     ev.At.UnixMilli(),
		Class:    "interposed.enforcement",
		Activity: ev.Kind.String(),
		Decision: decision,
		PID:      ev.PID,
		Process:  ev.Process,
		Target:   ev.Target,
		Dev:      ev.FileID.Dev,
		Ino:      ev.FileID.Ino,
		Args:     ev.ProcArgs,
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b = append(b, '\n')
	_, err = s.W.Write(b)
	return err
}

func (s *OCSFSink) Close() error { return nil }

// AnonymousIdentity resolves every subject to an unverified pid principal. It is
// the honest default when no identity layer is plugged in: the core never
// claims an actor is verified without a checked signature.
type AnonymousIdentity struct{}

func (AnonymousIdentity) Resolve(_ context.Context, s seam.Subject) (seam.Principal, error) {
	p := seam.Anonymous(s.PID)
	if s.BinaryPath != "" {
		p.Attrs = map[string]string{"binary": s.BinaryPath}
	}
	return p, nil
}

// AutoDeny refuses every approval request. It is the fail-closed default when no
// human gate is present: a mutating action that policy routed to "ask" is
// denied, never silently allowed.
type AutoDeny struct{}

func (AutoDeny) Decide(context.Context, seam.ApprovalRequest) (enforcer.Decision, error) {
	return enforcer.DecisionDeny, nil
}

// AutoAllow approves every request. DEVELOPMENT ONLY: it turns "ask" into
// "allow" with no human in the loop. Never use it in a real deployment; it
// exists so the gate loop can be exercised in tests.
type AutoAllow struct{}

func (AutoAllow) Decide(context.Context, seam.ApprovalRequest) (enforcer.Decision, error) {
	return enforcer.DecisionAllow, nil
}

// compile-time assertions.
var (
	_ seam.PolicySource     = FilePolicySource{}
	_ seam.PolicySource     = SignedFilePolicySource{}
	_ seam.PolicySource     = StaticPolicySource{}
	_ seam.AuditSink        = (*OCSFSink)(nil)
	_ seam.IdentityResolver = AnonymousIdentity{}
	_ seam.ApprovalGate     = AutoDeny{}
	_ seam.ApprovalGate     = AutoAllow{}
)
