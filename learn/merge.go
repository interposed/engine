package learn

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	gopath "path"
	"strings"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/ingress"
	"github.com/interposed/engine/policy"
)

// ErrStale is returned when a proposal is merged against a policy other than
// the one it was computed from. The diff an owner reviewed is no longer the
// diff that would be applied, so it must be recomputed.
var ErrStale = errors.New("learn: the policy changed since this proposal was made; propose again")

// PolicySHA256 is the hash a proposal binds to: the sha256 of the policy file's
// exact bytes.
func PolicySHA256(policyYAML []byte) string {
	sum := sha256.Sum256(policyYAML)
	return hex.EncodeToString(sum[:])
}

// Merge returns the policy YAML with the selected proposal rules added. It does
// not apply anything: the result is what the owner signs and submits through
// the normal policy gate.
//
// currentYAML must be the exact bytes the proposal was computed against (its
// BasePolicySHA256), or Merge returns ErrStale. ruleIDs names the rules to add;
// an id that is not in the proposal is an error, so a held-back item (which has
// no rule id) can never be merged. A rule the policy already covers is skipped.
// The policy's posture is never changed.
//
// A stored proposal is data read back from disk, so every selected rule is
// re-judged here against the never-propose lists, not only checked for shape:
// a rule that could not have come out of the synthesizer is refused.
func Merge(currentYAML []byte, p *Proposal, ruleIDs []string, o Options) (merged []byte, added int, err error) {
	if p == nil {
		return nil, 0, errors.New("learn: no proposal")
	}
	if PolicySHA256(currentYAML) != p.BasePolicySHA256 {
		return nil, 0, ErrStale
	}
	pol, err := policy.Parse(currentYAML)
	if err != nil {
		return nil, 0, err
	}
	byID := make(map[string]*ProposedRule, len(p.Rules))
	for i := range p.Rules {
		byID[p.Rules[i].ID] = &p.Rules[i]
	}
	posture := pol.Posture
	seen := map[string]bool{}
	for _, id := range ruleIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		r := byID[id]
		if r == nil {
			return nil, 0, fmt.Errorf("learn: rule %q is not in proposal %s", id, p.ID)
		}
		switch {
		case r.Exec != nil:
			// A proposal is data that crossed a trust boundary on its way back;
			// only an allow of an absolute path is ever merged.
			if r.Exec.Action != policy.Allow || len(r.Exec.Path) == 0 || r.Exec.Path[0] != '/' {
				return nil, 0, fmt.Errorf("learn: rule %q is not a plain exec allow", id)
			}
			if e := pol.NeverProposePath(gopath.Clean(r.Exec.Path)); e != "" {
				return nil, 0, fmt.Errorf("learn: rule %q: %s", id, reasonOwnerList(e))
			}
			if act, _ := pol.DecideExec(enforcerIDNone, r.Exec.Path); act == policy.Allow {
				continue
			}
			pol.Exec = append(pol.Exec, policy.ExecRule{Action: policy.Allow, Path: r.Exec.Path})
			added++
		case r.File != nil:
			if r.File.Action != policy.Allow || len(r.File.Path) == 0 || r.File.Path[0] != '/' {
				return nil, 0, fmt.Errorf("learn: rule %q is not a plain file allow", id)
			}
			if why := neverProposeWrite(gopath.Clean(r.File.Path), o.StateDir); why != "" {
				return nil, 0, fmt.Errorf("learn: rule %q: %s", id, why)
			}
			if e := pol.NeverProposePath(gopath.Clean(r.File.Path)); e != "" {
				return nil, 0, fmt.Errorf("learn: rule %q: %s", id, reasonOwnerList(e))
			}
			if act, _ := pol.DecideFileWrite(r.File.Path); act == policy.Allow {
				continue
			}
			pol.File = append(pol.File, policy.FileRule{Action: policy.Allow, Path: r.File.Path})
			added++
		case r.Egress != nil:
			// The synthesizer only ever proposes an exact host (a name or one
			// address), with no port or one port. Anything else - a CIDR, a
			// wildcard, a path - did not come from it and is refused.
			e := r.Egress
			if e.Action == policy.Allow && e.Host == "" && e.Path == "" && e.Port == 0 &&
				(e.CIDR == LoopbackV4 || e.CIDR == LoopbackV6) {
				// The one CIDR the synthesizer proposes: the loopback range.
				probe := net.ParseIP("127.0.0.1")
				if e.CIDR == LoopbackV6 {
					probe = net.IPv6loopback
				}
				if act, _ := pol.DecideEgress(probe, 0, ""); act != policy.Allow {
					pol.Egress = append(pol.Egress, policy.EgressRule{Action: policy.Allow, CIDR: e.CIDR})
					added++
				}
				continue
			}
			if e.Action != policy.Allow || e.Host == "" || e.CIDR != "" || e.Path != "" ||
				e.Port < 0 || strings.ContainsAny(e.Host, "*/ ") {
				return nil, 0, fmt.Errorf("learn: rule %q is not a plain egress allow of one host", id)
			}
			if why := neverProposeEgress(net.ParseIP(e.Host)); why != "" {
				return nil, 0, fmt.Errorf("learn: rule %q: %s", id, why)
			}
			if own := pol.NeverProposeDest(net.ParseIP(e.Host), e.Host); own != "" {
				return nil, 0, fmt.Errorf("learn: rule %q: %s", id, reasonOwnerList(own))
			}
			if act, why := DecideEgress(pol, net.ParseIP(e.Host), e.Port, e.Host); act == policy.Allow {
				continue
			} else if !strings.HasSuffix(why, "default") {
				return nil, 0, fmt.Errorf("learn: rule %q: the policy explicitly refuses this (%s)", id, why)
			}
			pol.Egress = append(pol.Egress, policy.EgressRule{Action: policy.Allow, Host: e.Host, Port: e.Port})
			added++
		case r.Ingress != nil:
			// The synthesizer only ever proposes an allow of one port, from
			// anywhere, from a non-public class, or from a private /16.
			in := *r.Ingress
			if err := in.Validate(); err != nil {
				return nil, 0, fmt.Errorf("learn: rule %q: %v", id, err)
			}
			if in.Action != ingress.Allow || in.Port <= 0 || in.From == ingress.FromPublic || in.From == ingress.FromLoopback {
				return nil, 0, fmt.Errorf("learn: rule %q is not a plain ingress allow of one port", id)
			}
			if p, err := netip.ParsePrefix(in.From); err == nil {
				if ingress.Class(p.Addr()) == ingress.FromPublic || p.Bits() < 16 {
					return nil, 0, fmt.Errorf("learn: rule %q: a learned ingress range must be private and no wider than a /16", id)
				}
			}
			dup := false
			for _, have := range pol.Ingress {
				if have == in {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			pol.Ingress = append(pol.Ingress, in)
			added++
		default:
			return nil, 0, fmt.Errorf("learn: rule %q has no body", id)
		}
	}
	// A policy that carries learned rules is a learned profile: from the
	// moment the owner signs it, anything outside it is flagged. The marker is
	// part of what is signed.
	if len(ruleIDs) > 0 {
		if pol.Learn == nil {
			pol.Learn = &policy.Learn{}
		}
		pol.Learn.Profile = p.ID
		if pol.Learn.Profile == "" {
			pol.Learn.Profile = "learned"
		}
	}
	pol.Posture = posture
	if err := pol.Validate(); err != nil {
		return nil, 0, fmt.Errorf("learn: merged policy is not valid: %w", err)
	}
	out, err := policy.Marshal(pol)
	if err != nil {
		return nil, 0, err
	}
	// The merged file must itself parse under the strict loader, or it could
	// never be applied.
	if _, err := policy.Parse(out); err != nil {
		return nil, 0, fmt.Errorf("learn: merged policy does not round-trip: %w", err)
	}
	return out, added, nil
}

// enforcerIDNone is the "any on-disk file" identity for the coverage check in
// Merge. DecideExec treats a zero id as an unlinked binary and denies it, which
// would make every path look uncovered; a non-zero placeholder asks the real
// question, "does a path rule already allow this".
var enforcerIDNone = enforcer.FileID{Dev: ^uint64(0), Ino: ^uint64(0)}
