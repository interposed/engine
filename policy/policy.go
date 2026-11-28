// Package policy is the core's configuration model: the rules and profiles an
// enforcer applies, expressed in YAML. It is pure data plus pure decision
// logic, so it builds and tests on any platform. The kernel backend compiles
// these rules into its maps; the no-op backend and the unit tests use the same
// Decide methods directly.
//
// Config format is YAML (the stack's existing choice). Keep it small and auditable: a reviewer should
// be able to read a policy file and know exactly what an agent may do.
package policy

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	gopath "path"
	"strconv"
	"strings"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/ingress"
)

// Action is a rule or default verdict.
type Action string

const (
	Allow      Action = "allow"      // permit, recorded in the policy allow list
	Deny       Action = "deny"       // refuse, recorded in the policy deny list
	Quarantine Action = "quarantine" // not in allow or deny: held fail-closed, pending resolution (allow/deny by the session operator, or escalate to another decision-maker)
)

func (a Action) valid() bool { return a == Allow || a == Deny || a == Quarantine }

// actionRank orders verdicts by how much they block: Deny (2) > Quarantine (1)
// > Allow (0). An unknown value ranks as the most restrictive, so a malformed
// action never widens a composition.
func actionRank(a Action) int {
	switch a {
	case Allow:
		return 0
	case Quarantine:
		return 1
	default: // Deny or anything unrecognized
		return 2
	}
}

// ActionStricter reports whether a blocks strictly more than b. It is the
// no-widen comparator used to compose a supervision chain: the effective verdict
// is the strictest over the chain, so a subagent can never exceed its supervisor
// (enforcement-model INV-3).
func ActionStricter(a, b Action) bool { return actionRank(a) > actionRank(b) }

// postureRank orders enforcement postures by how much they block: Guard (3,
// hardens quarantine to a silent deny) > Enforce (2, blocks, holds for approval)
// > AgentManaged (1, a meta-posture that should be resolved before here) >
// Observe (0, allows through). Used to pick the governing posture of a chain.
func postureRank(p Posture) int {
	switch p {
	case Guard:
		return 3
	case Enforce:
		return 2
	case AgentManaged:
		return 1
	default: // Observe or unrecognized
		return 0
	}
}

// StricterPosture returns whichever posture blocks more, so a Guard supervisor
// binds a subagent whose own mandate is merely Observe (enforcement-model INV-3).
func StricterPosture(a, b Posture) Posture {
	if postureRank(b) > postureRank(a) {
		return b
	}
	return a
}

// Posture is the enforcement posture for policy denials.
type Posture string

const (
	Enforce Posture = "enforce" // a policy deny blocks; the unknown is held for approval
	Guard   Posture = "guard"   // a policy deny blocks; a quarantine hardens to a silent deny (no approval path, nothing held)
	Observe Posture = "observe" // a policy deny is recorded and allowed through
	// AgentManaged is a meta-posture: the machine defers each decision to the
	// acting agent's own policy. An enrolled agent with a policy is governed by
	// it; an unenrolled or policy-less caller hits the guard floor. The decider
	// resolves it to a concrete policy before classifying, so it never reaches
	// the posture switch itself.
	AgentManaged Posture = "agent-managed"
)

// Scope is the enforcement LEVEL: which processes the machine plane adopts. It
// is orthogonal to Posture (Posture says what to do with an unknown; Scope says
// whose unknowns the machine watches at all).
type Scope string

const (
	// ScopeMachine adopts every interactive process machine-wide, so raw shell
	// commands are held per policy under guard/enforce. Powerful, but a
	// default-deny mandate can lock out an operator's own session.
	ScopeMachine Scope = "machine"
	// ScopeAgent leaves the machine plane passive: unidentified shells run
	// unwatched, and agents are governed through the cooperative plane only.
	// The safe level - no lockout risk.
	ScopeAgent Scope = "agent"
)

func (s Scope) validScope() bool { return s == ScopeMachine || s == ScopeAgent }

// Policy is a named, versioned rule set. Profiles are named sub-policies (for
// example per tier or per agent) resolved by name; a profile inherits the
// parent's Defaults and Posture unless it sets its own.
type Policy struct {
	Version  int          `yaml:"version" json:"version"`
	Name     string       `yaml:"name" json:"name"`
	Posture  Posture      `yaml:"posture" json:"posture"`
	Scope    Scope        `yaml:"scope,omitempty" json:"scope,omitempty"`
	Defaults Defaults     `yaml:"defaults" json:"defaults"`
	Egress   []EgressRule `yaml:"egress" json:"egress"`
	Exec     []ExecRule   `yaml:"exec" json:"exec"`
	File     []FileRule   `yaml:"file" json:"file"`
	// Ingress is the inbound family: who may connect to which local port. It
	// is DETECT-ONLY in this version. Nothing here blocks a connection; it is
	// the baseline the ADR addon flags departures from.
	Ingress  []IngressRule      `yaml:"ingress,omitempty" json:"ingress,omitempty"`
	Memory   []MemoryRule       `yaml:"memory,omitempty" json:"memory,omitempty"`
	Limits   *Limits            `yaml:"limits,omitempty" json:"limits,omitempty"`
	Learn    *Learn             `yaml:"learn,omitempty" json:"learn,omitempty"`
	Profiles map[string]*Policy `yaml:"profiles,omitempty" json:"profiles,omitempty"`
}

// Learn is what the owner tells the learn loop. It changes no verdict: it only
// narrows what the synthesizer may suggest.
type Learn struct {
	NeverPropose *NeverPropose `yaml:"never_propose,omitempty" json:"never_propose,omitempty"`
	// Profile marks this policy as a learned profile: the owner applied rules
	// built from what the node was seen doing, and wants anything outside
	// them flagged. It holds the id of the proposal the rules came from (or
	// any label, for a profile written by hand). Empty means no baseline, and
	// nothing is flagged as outside one.
	Profile string `yaml:"profile,omitempty" json:"profile,omitempty"`
}

// HasProfile reports whether the owner marked this policy as a baseline.
func (p *Policy) HasProfile() bool { return p != nil && p.Learn != nil && p.Learn.Profile != "" }

// NeverPropose is the owner's own list of things that must never turn into a
// suggested rule, on top of the built-in list (system trees, credential
// directories, the metadata address). Something on it that a service does is
// still recorded and shown as held back; allowing it is a rule written by hand.
//
// Paths cover both running a program and writing a file at or under the path.
// Hosts are a DNS name, exact or with a leading "*." wildcard. CIDRs are
// address ranges.
type NeverPropose struct {
	Paths []string `yaml:"paths,omitempty" json:"paths,omitempty"`
	Hosts []string `yaml:"hosts,omitempty" json:"hosts,omitempty"`
	CIDRs []string `yaml:"cidrs,omitempty" json:"cidrs,omitempty"`
}

// maxNeverPropose bounds each list, so a policy cannot make every proposal an
// expensive scan.
const maxNeverPropose = 256

func (n *NeverPropose) validate(name string) error {
	if n == nil {
		return nil
	}
	if len(n.Paths) > maxNeverPropose || len(n.Hosts) > maxNeverPropose || len(n.CIDRs) > maxNeverPropose {
		return fmt.Errorf("policy %q: learn.never_propose: at most %d entries per list", name, maxNeverPropose)
	}
	for _, p := range n.Paths {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "*?\x00") {
			return fmt.Errorf("policy %q: learn.never_propose path %q must be an absolute path with no wildcard", name, p)
		}
	}
	for _, h := range n.Hosts {
		t := strings.TrimPrefix(h, "*.")
		if t == "" || strings.ContainsAny(t, "*/ :") {
			return fmt.Errorf("policy %q: learn.never_propose host %q must be a name, or *.name", name, h)
		}
	}
	for _, c := range n.CIDRs {
		if _, _, err := net.ParseCIDR(c); err != nil {
			return fmt.Errorf("policy %q: learn.never_propose cidr %q: %v", name, c, err)
		}
	}
	return nil
}

// NeverProposePath reports the entry of the owner's list that covers path, or
// "". An entry covers the path itself and everything under it.
func (p *Policy) NeverProposePath(path string) string {
	if p == nil || p.Learn == nil || p.Learn.NeverPropose == nil {
		return ""
	}
	for _, e := range p.Learn.NeverPropose.Paths {
		c := strings.TrimRight(e, "/")
		if c == "" {
			return e // "/" covers everything
		}
		if path == c || strings.HasPrefix(path, c+"/") {
			return e
		}
	}
	return ""
}

// NeverProposeDest reports the entry of the owner's list that covers a
// destination, or "". host may be empty and ip may be nil.
func (p *Policy) NeverProposeDest(ip net.IP, host string) string {
	if p == nil || p.Learn == nil || p.Learn.NeverPropose == nil {
		return ""
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, e := range p.Learn.NeverPropose.Hosts {
		le := strings.ToLower(e)
		if host == "" {
			break
		}
		if strings.HasPrefix(le, "*.") {
			if strings.HasSuffix(host, le[1:]) || host == le[2:] {
				return e
			}
		} else if host == le {
			return e
		}
	}
	if ip != nil {
		for _, e := range p.Learn.NeverPropose.CIDRs {
			if _, n, err := net.ParseCIDR(e); err == nil && n.Contains(ip) {
				return e
			}
		}
	}
	return ""
}

// Defaults are the fall-through verdicts when no rule matches. The safe values
// are deny for egress and file writes and quarantine for exec (an unknown binary
// is held fail-closed, pending resolution); an empty Defaults block is
// normalized to those by Normalize, never to allow.
type Defaults struct {
	Exec      Action `yaml:"exec" json:"exec"`
	FileWrite Action `yaml:"file_write" json:"file_write"`
	Egress    Action `yaml:"egress" json:"egress"`
	// Ingress is the fall-through for an inbound connection no ingress rule
	// names. Omitted means allow, so a policy written before the family
	// existed behaves exactly as it did.
	Ingress Action `yaml:"ingress,omitempty" json:"ingress,omitempty"`
}

// IngressRule is one inbound rule; see package ingress for how it matches.
type IngressRule = ingress.Rule

// DecideIngress judges an inbound connection: the local port, the peer and the
// workload that accepted it. The reason ends in "default" when no rule named
// the connection, which is how a caller tells "inside the profile" from
// "nobody said". It is advisory in this version: nothing blocks on it.
func (p *Policy) DecideIngress(port int, peer netip.Addr, unit string) (Action, string) {
	v := ingress.Decide(p.Ingress, port, peer, unit)
	switch {
	case v.Matched && v.Allow:
		return Allow, "ingress rule: " + v.Rule
	case v.Matched:
		return Deny, "ingress rule: " + v.Rule
	}
	if p.Defaults.Ingress == Deny {
		return Deny, "ingress default"
	}
	return Allow, "ingress default"
}

// EgressRule matches an outbound connection. A rule matches when every field it
// sets matches: Host is a DNS name (exact, or a leading "*." wildcard), CIDR is
// an IP range, Port is a destination port (0 = any). Host and CIDR are mutually
// exclusive within one rule.
//
// Path optionally scopes a host rule to a URL path: an exact path, or a
// trailing "/*" that matches the prefix and everything under it
// ("/v0/*" matches /v0 and /v0/item/1.json). "example.com/v0/*" in the host
// field is accepted spelling; Normalize splits it. A path is only visible at
// the URL-decision layer (DecideURL, consulted by a broker or approval gate
// that sees the request before it is made); the kernel sees only the
// connection, so at connection level an allow with a path opens the host and a
// deny with a path does not close it (DecideEgress ignores partial-path
// denies; the sibling paths may be allowed).
type EgressRule struct {
	Action Action `yaml:"action" json:"action"`
	Host   string `yaml:"host,omitempty" json:"host,omitempty"`
	CIDR   string `yaml:"cidr,omitempty" json:"cidr,omitempty"`
	Port   int    `yaml:"port,omitempty" json:"port,omitempty"`
	Path   string `yaml:"path,omitempty" json:"path,omitempty"`
}

// ExecRule matches a binary. Path is the absolute path; when Dev and Ino are
// set they are the authoritative match key (inode identity, Workstream A1) and
// Path is only a label. A rule with neither Path nor an inode matches nothing.
type ExecRule struct {
	Action Action `yaml:"action" json:"action"`
	Path   string `yaml:"path,omitempty" json:"path,omitempty"`
	Dev    uint64 `yaml:"dev,omitempty" json:"dev,omitempty"`
	Ino    uint64 `yaml:"ino,omitempty" json:"ino,omitempty"`
}

// FileRule marks a path subtree for protection. A protected path has its writes
// and deletes gated (Action quarantine or deny). Reads are NOT gated by the
// Action - coercive-lite is write+egress governance - UNLESS Confidential is
// set, which additionally seals the file's inode read-confidential: a watched
// process then cannot read it (open, fd-pass, mmap, or read an inherited fd).
// Confidential applies only to a concrete regular file, not a subtree.
type FileRule struct {
	Action       Action `yaml:"action" json:"action"`
	Path         string `yaml:"path" json:"path"`
	Confidential bool   `yaml:"confidential,omitempty" json:"confidential,omitempty"`
}

// MemoryRule authorizes (or refuses) an agent's writes to a memory target: a
// "<provider>:<namespace>" string such as "mem0:alice" or "turbopuffer:prod".
// Target is matched exactly, or by a single trailing "*" wildcard ("mem0:*"
// covers every namespace under the mem0 provider, "*" covers all), nothing else.
//
// This is the owner-signed grant that bounds which namespaces an agent may
// mutate, and therefore which a rollback node it authors may name. It closes the
// confused-deputy the audit flagged: an agent's rollback node carries an
// agent-asserted Target, and the standing executor leases a provider credential
// to reverse it; without this grant an agent could name a namespace it was never
// authorized to write and steer the executor's privileged key at it. The grant is
// an allow-list (no match is a deny), so an agent reaches only the namespaces the
// owner explicitly handed it.
type MemoryRule struct {
	Action Action `yaml:"action" json:"action"`
	Target string `yaml:"target" json:"target"`
}

// Limits are resource ceilings applied to the supervised process tree at spawn,
// inherited across the exec of the target. A zero field is unset (the inherited
// limit stands).
//
// Two tiers. The POSIX rlimit tier (CPUSeconds..Processes) is applied with
// setrlimit(2) and is the portable floor; Processes maps to RLIMIT_NPROC, which
// the kernel counts per real-UID, so it is a coarse cap on the whole uid rather
// than this tree alone. The cgroup v2 tier (MemoryMaxBytes, PidsMax, CPUPercent)
// is per-tree and accurate where rlimits are coarse: a real RSS ceiling that
// OOM-kills, a per-tree process cap, and CPU bandwidth. The cgroup tier applies
// only on a cgroup v2 host; see docs/CGROUP-LIMITS.md.
type Limits struct {
	CPUSeconds    uint64 `yaml:"cpu_seconds,omitempty" json:"cpu_seconds,omitempty"`         // RLIMIT_CPU
	MemoryBytes   uint64 `yaml:"memory_bytes,omitempty" json:"memory_bytes,omitempty"`       // RLIMIT_AS
	FileSizeBytes uint64 `yaml:"file_size_bytes,omitempty" json:"file_size_bytes,omitempty"` // RLIMIT_FSIZE
	OpenFiles     uint64 `yaml:"open_files,omitempty" json:"open_files,omitempty"`           // RLIMIT_NOFILE
	Processes     uint64 `yaml:"processes,omitempty" json:"processes,omitempty"`             // RLIMIT_NPROC (per-uid)

	// cgroup v2 tier (applied on a cgroup v2 host; see docs/CGROUP-LIMITS.md):
	MemoryMaxBytes uint64 `yaml:"memory_max_bytes,omitempty" json:"memory_max_bytes,omitempty"` // memory.max - RSS+cache ceiling, OOM-kills the tree
	PidsMax        uint64 `yaml:"pids_max,omitempty" json:"pids_max,omitempty"`                 // pids.max - per-tree process/thread cap
	CPUPercent     uint32 `yaml:"cpu_percent,omitempty" json:"cpu_percent,omitempty"`           // cpu.max - percent of one CPU (quota = percent/100 * period)
}

// HasCgroup reports whether any cgroup v2 tier field is set.
func (l *Limits) HasCgroup() bool {
	return l != nil && (l.MemoryMaxBytes != 0 || l.PidsMax != 0 || l.CPUPercent != 0)
}

// Normalize fills empty fields with safe (never allow) defaults and lowercases
// enumerals, so a terse file still denies by default. It is idempotent.
func (p *Policy) Normalize() {
	if p.Version == 0 {
		p.Version = 1
	}
	if p.Posture == "" {
		p.Posture = Enforce
	}
	if p.Scope == "" {
		// Default to machine-wide, matching the deployed daemon's prior
		// hardcoded behavior; the operator always sends an explicit scope.
		p.Scope = ScopeMachine
	}
	if p.Defaults.Exec == "" {
		p.Defaults.Exec = Quarantine
	}
	if p.Defaults.FileWrite == "" {
		p.Defaults.FileWrite = Deny
	}
	if p.Defaults.Egress == "" {
		p.Defaults.Egress = Deny
	}
	for i := range p.Egress {
		normalizeEgressPath(&p.Egress[i])
	}
	for _, sub := range p.Profiles {
		if sub == nil {
			// A profile key with no body (`profiles:\n foo:`) yields a nil
			// sub-policy. Don't dereference it here; Validate rejects it with a
			// clear error. Guarding this keeps a malformed file from crashing
			// the loader (Parse normalizes before it validates).
			continue
		}
		if sub.Posture == "" {
			sub.Posture = p.Posture
		}
		if sub.Scope == "" {
			sub.Scope = p.Scope
		}
		if sub.Defaults == (Defaults{}) {
			sub.Defaults = p.Defaults
		}
		if sub.Limits == nil {
			sub.Limits = p.Limits // a profile inherits the base limits unless it sets its own
		}
		sub.Normalize()
	}
}

// normalizeEgressPath canonicalizes a rule's URL-path scope. "example.com/v0/*"
// written in the host field splits into Host and Path; a path missing its
// leading "/" gains one; a path that means "any path" ("*", "/", "/*")
// collapses to empty, which makes the rule a plain host rule - important
// because a deny on "example.com/*" must close the host at connection level,
// and only a rule WITHOUT a path does that.
func normalizeEgressPath(r *EgressRule) {
	if i := strings.IndexByte(r.Host, '/'); i >= 0 {
		if r.Path == "" {
			r.Path = r.Host[i:]
		}
		r.Host = r.Host[:i]
	}
	if r.Path != "" && !strings.HasPrefix(r.Path, "/") {
		r.Path = "/" + r.Path
	}
	switch r.Path {
	case "/", "/*", "/**":
		r.Path = ""
	}
}

// Validate reports the first structural problem, or nil. A nil or empty policy
// is invalid: the core refuses to run on a policy it cannot read, rather than
// fall open.
func (p *Policy) Validate() error {
	if p == nil {
		return fmt.Errorf("policy: nil")
	}
	if p.Learn != nil {
		if err := p.Learn.NeverPropose.validate(p.Name); err != nil {
			return err
		}
		if len(p.Learn.Profile) > 128 || strings.ContainsAny(p.Learn.Profile, " \n\t") {
			return fmt.Errorf("policy %q: learn.profile must be a short label with no spaces", p.Name)
		}
	}
	if err := ingress.ValidateAll(p.Ingress); err != nil {
		return fmt.Errorf("policy %q: %w", p.Name, err)
	}
	if d := p.Defaults.Ingress; d != "" && d != Allow && d != Deny {
		return fmt.Errorf("policy %q: defaults.ingress %q must be allow or deny", p.Name, d)
	}
	if !p.Posture.validPosture() {
		return fmt.Errorf("policy %q: invalid posture %q", p.Name, p.Posture)
	}
	if p.Scope != "" && !p.Scope.validScope() {
		return fmt.Errorf("policy %q: invalid scope %q (want machine or agent)", p.Name, p.Scope)
	}
	// The fall-through defaults must each be a defined action. Normalize only
	// fills an EMPTY default; a non-empty but invalid one (e.g. `exec: 0`) would
	// otherwise reach the kernel as a nonsense verdict. Reject it here.
	if !p.Defaults.Exec.valid() {
		return fmt.Errorf("policy %q: invalid defaults.exec %q", p.Name, p.Defaults.Exec)
	}
	if !p.Defaults.FileWrite.valid() {
		return fmt.Errorf("policy %q: invalid defaults.file_write %q", p.Name, p.Defaults.FileWrite)
	}
	if !p.Defaults.Egress.valid() {
		return fmt.Errorf("policy %q: invalid defaults.egress %q", p.Name, p.Defaults.Egress)
	}
	for i, r := range p.Egress {
		if !r.Action.valid() {
			return fmt.Errorf("egress[%d]: invalid action %q", i, r.Action)
		}
		if r.Host != "" && r.CIDR != "" {
			return fmt.Errorf("egress[%d]: set host or cidr, not both", i)
		}
		if r.CIDR != "" {
			if _, _, err := net.ParseCIDR(r.CIDR); err != nil {
				return fmt.Errorf("egress[%d]: bad cidr %q: %w", i, r.CIDR, err)
			}
			// A CIDR rule is an address-range match on any port (the LPM trie
			// keys on the address only). Reject a port here rather than silently
			// ignore it; a port-specific verdict is an exact host:<ip> rule.
			if r.Port != 0 {
				return fmt.Errorf("egress[%d]: cidr %q with port %d is unsupported (a cidr matches the whole range on any port); use an exact host:<ip> rule for a port-specific verdict", i, r.CIDR, r.Port)
			}
		}
		if r.Port < 0 || r.Port > 65535 {
			return fmt.Errorf("egress[%d]: port %d out of range", i, r.Port)
		}
		// A rule with no host, no cidr, and no port matches nothing - it is an
		// author error (often a key typo that dropped the real matcher), and
		// silently keeping it would make the operator believe a rule is active
		// that enforces nothing. Reject it, as exec and file rules already do.
		if r.Host == "" && r.CIDR == "" && r.Port == 0 {
			return fmt.Errorf("egress[%d]: rule matches nothing (set host, cidr, or port)", i)
		}
		if r.Path != "" {
			if r.Host == "" {
				return fmt.Errorf("egress[%d]: path %q needs a host (a path scopes URLs of one host)", i, r.Path)
			}
			// Note: Validate runs on a Normalized policy (Parse normalizes
			// first), so a path reaching here starts with "/" and is not a
			// bare any-path. The wildcard is a single trailing "/*"; an
			// interior or repeated "*" has no defined meaning - reject it
			// rather than silently match less than the author intended.
			if star := strings.IndexByte(r.Path, '*'); star >= 0 && (star != len(r.Path)-1 || !strings.HasSuffix(r.Path, "/*")) {
				return fmt.Errorf("egress[%d]: path %q: \"*\" is only valid as a trailing \"/*\"", i, r.Path)
			}
		}
	}
	for i, r := range p.Exec {
		if !r.Action.valid() {
			return fmt.Errorf("exec[%d]: invalid action %q", i, r.Action)
		}
		if r.Path == "" && r.Dev == 0 && r.Ino == 0 {
			return fmt.Errorf("exec[%d]: rule matches nothing (no path or inode)", i)
		}
	}
	for i, r := range p.File {
		if !r.Action.valid() {
			return fmt.Errorf("file[%d]: invalid action %q", i, r.Action)
		}
		if r.Path == "" {
			return fmt.Errorf("file[%d]: empty path", i)
		}
	}
	for i, r := range p.Memory {
		// Only allow and deny express a namespace grant; quarantine has no meaning
		// for an allow-list authorization and would silently refuse (DecideMemory
		// authorizes on Allow alone), so reject it rather than let an author
		// believe a quarantine grant permits a write.
		if r.Action != Allow && r.Action != Deny {
			return fmt.Errorf("memory[%d]: action must be allow or deny, got %q", i, r.Action)
		}
		if r.Target == "" {
			return fmt.Errorf("memory[%d]: empty target (set a \"<provider>:<namespace>\" target or a trailing wildcard)", i)
		}
		// The wildcard is a single trailing "*" ("mem0:*" or "*"); an interior or
		// repeated "*" has no defined meaning and would match less than intended.
		if star := strings.IndexByte(r.Target, '*'); star >= 0 && star != len(r.Target)-1 {
			return fmt.Errorf("memory[%d]: target %q: \"*\" is only valid as a trailing wildcard", i, r.Target)
		}
	}
	for name, sub := range p.Profiles {
		if sub == nil {
			return fmt.Errorf("profile %q: empty (a profile key needs a body)", name)
		}
		if err := sub.Validate(); err != nil {
			return fmt.Errorf("profile %q: %w", name, err)
		}
	}
	return nil
}

func (ps Posture) validPosture() bool {
	return ps == Enforce || ps == Guard || ps == Observe || ps == AgentManaged
}

// harden applies the posture to a computed verdict. Under GUARD a quarantine
// hardens to a silent deny: guard wires no approval plane and holds nothing,
// so returning "quarantine" (held pending resolution) would promise a ceremony
// that will never happen. The same policy file is portable across postures -
// its quarantine rules and defaults mean "hold and ask" under enforce and
// "deny" under guard. Enforce and observe pass the verdict through unchanged
// (observe's allow-through is the runtime's job; the audit keeps the computed
// verdict).
func (p *Policy) harden(a Action, reason string) (Action, string) {
	return p.Effective(a), reason + hardenSuffix(p.Posture, a)
}

func hardenSuffix(ps Posture, a Action) string {
	if ps == Guard && a == Quarantine {
		return " (guard)"
	}
	return ""
}

// Effective is the posture-hardened reading of a rule action: under GUARD a
// quarantine IS a deny, everywhere. Exported so the layers that read raw rule
// actions - the compiler programming kernel verdicts, the run commands
// deciding whether an unenforceable rule is fatal - apply the same hardening
// the Decide* verdicts do; testing the literal action there lets a hardened
// deny fail open or compile to a grant-openable hold (audit findings run-5
// engine/compile:Compile:guard-quarantine-compiles-to-grant-openable-kernel-
// hold and engine/cmd/run:unresolved-quarantine-and-wildcard-egress-fail-
// open-under-default-allow).
func (p *Policy) Effective(a Action) Action {
	if p.Posture == Guard && a == Quarantine {
		return Deny
	}
	return a
}

// Profile returns the named sub-policy, or the base policy when name is empty or
// unknown (so a missing profile falls back to the base, never to allow).
func (p *Policy) Profile(name string) *Policy {
	if name == "" || p.Profiles == nil {
		return p
	}
	if sub, ok := p.Profiles[name]; ok {
		return sub
	}
	return p
}

// DecideExec returns the verdict for executing a binary identified by id (inode)
// and labelled path. An inode rule wins over a path rule; an unlinked binary
// (id.Zero) is denied unless a rule explicitly allows its path, per A1.
// The verdict is posture-hardened (quarantine -> deny under GUARD).
func (p *Policy) DecideExec(id enforcer.FileID, path string) (Action, string) {
	return p.harden(p.decideExec(id, path))
}

func (p *Policy) decideExec(id enforcer.FileID, path string) (Action, string) {
	for _, r := range p.Exec {
		if (r.Dev != 0 || r.Ino != 0) && r.Dev == id.Dev && r.Ino == id.Ino {
			return r.Action, "exec: inode rule"
		}
	}
	if id.Zero() {
		// No stable on-disk identity (memfd / deleted). Only an explicit path
		// allow lets it run; otherwise deny regardless of the exec default.
		for _, r := range p.Exec {
			if r.Path != "" && r.Path == path && r.Action == Allow {
				return Allow, "exec: explicit allow of unlinked path"
			}
		}
		return Deny, "exec: unlinked binary (no stable identity)"
	}
	for _, r := range p.Exec {
		if r.Path != "" && r.Path == path {
			return r.Action, "exec: path rule"
		}
	}
	return p.Defaults.Exec, "exec: default"
}

// DecideEgress returns the verdict for an outbound connection to ip:port with an
// optional resolved host. Rules are ranked deny > quarantine > allow, mirroring
// the kernel: a deny cannot be shadowed by anything, and a quarantine (held
// pending approval) cannot be shadowed by an allow. A nil ip with a host
// matches host rules only.
// The verdict is posture-hardened (quarantine -> deny under GUARD).
func (p *Policy) DecideEgress(ip net.IP, port int, host string) (Action, string) {
	return p.harden(p.decideEgress(ip, port, host))
}

func (p *Policy) decideEgress(ip net.IP, port int, host string) (Action, string) {
	for _, r := range p.Egress {
		if r.Action == Deny && r.matches(ip, port, host) {
			return Deny, "egress: deny rule"
		}
	}
	for _, r := range p.Egress {
		if r.Action == Quarantine && r.matches(ip, port, host) {
			return Quarantine, "egress: quarantine rule"
		}
	}
	for _, r := range p.Egress {
		if r.Action != Deny && r.Action != Quarantine && r.matches(ip, port, host) {
			return r.Action, "egress: rule"
		}
	}
	return p.Defaults.Egress, "egress: default"
}

func (r EgressRule) matches(ip net.IP, port int, host string) bool {
	// A path-scoped deny or quarantine cannot gate a connection: the kernel
	// (and this connection-level decision) cannot see which path a TLS request
	// carries, and the host's other paths may be allowed - closing or holding
	// the connection would take the allowed siblings with it. Both are
	// enforced where paths are visible, in DecideURL. A path-scoped allow DOES
	// match here - its paths are unreachable unless the host connection opens.
	if (r.Action == Deny || r.Action == Quarantine) && r.Path != "" {
		return false
	}
	if r.Port != 0 && r.Port != port {
		return false
	}
	switch {
	case r.Host != "":
		return hostMatch(r.Host, host)
	case r.CIDR != "":
		_, n, err := net.ParseCIDR(r.CIDR)
		if err != nil || ip == nil {
			return false
		}
		return n.Contains(ip)
	default:
		// port-only rule
		return r.Port != 0
	}
}

// DecideURL returns the verdict for one outbound request named by URL, for a
// decision point that sees the request before it is made (a broker, an
// approval gate, a cooperative harness). This is where path-scoped rules are
// enforced: the kernel sees only the connection, but an approval surface sees
// "https://hacker-news.firebaseio.com/v0/item/1.json" - and once
// "hacker-news.firebaseio.com/v0/*" is allowed, every item under it passes
// without another ask. A URL without a scheme is read as https. Deny rules are
// evaluated before allow rules, mirroring DecideEgress. Dot segments in the
// path are resolved before matching, so "/v0/../admin" is judged as "/admin".
// The verdict is posture-hardened (quarantine -> deny under GUARD).
func (p *Policy) DecideURL(rawurl string) (Action, string) {
	return p.harden(p.decideURL(rawurl))
}

func (p *Policy) decideURL(rawurl string) (Action, string) {
	host, port, upath, err := splitURL(rawurl)
	if err != nil || host == "" {
		// An unparseable target can't be matched against anything: fail closed.
		return Deny, "url: unparseable"
	}
	ip := net.ParseIP(host)
	for _, r := range p.Egress {
		if r.Action == Deny && r.matchesURL(ip, host, port, upath) {
			return Deny, "url: deny rule"
		}
	}
	for _, r := range p.Egress {
		if r.Action == Quarantine && r.matchesURL(ip, host, port, upath) {
			return Quarantine, "url: quarantine rule"
		}
	}
	for _, r := range p.Egress {
		if r.Action != Deny && r.Action != Quarantine && r.matchesURL(ip, host, port, upath) {
			return r.Action, "url: rule"
		}
	}
	return p.Defaults.Egress, "url: default"
}

// matchesURL is the URL-level rule match: unlike the connection-level matches,
// it sees the path, so path-scoped rules (denies and quarantines included)
// participate.
func (r EgressRule) matchesURL(ip net.IP, host string, port int, upath string) bool {
	if r.Port != 0 && r.Port != port {
		return false
	}
	switch {
	case r.Host != "":
		if !hostMatch(r.Host, host) {
			return false
		}
		return r.Path == "" || pathMatch(r.Path, upath)
	case r.CIDR != "":
		_, n, err := net.ParseCIDR(r.CIDR)
		return err == nil && ip != nil && n.Contains(ip)
	default:
		return r.Port != 0
	}
}

// splitURL parses a request URL into hostname, effective port, and a cleaned
// path. A missing scheme is read as https; a missing port comes from the
// scheme (https 443, http 80, otherwise 0 = any-port rules only).
func splitURL(rawurl string) (host string, port int, upath string, err error) {
	if !strings.Contains(rawurl, "://") {
		rawurl = "https://" + rawurl
	}
	u, err := url.Parse(rawurl)
	if err != nil {
		return "", 0, "", err
	}
	host = strings.ToLower(u.Hostname())
	switch {
	case u.Port() != "":
		p, perr := strconv.Atoi(u.Port())
		if perr != nil {
			return "", 0, "", perr
		}
		port = p
	case u.Scheme == "https":
		port = 443
	case u.Scheme == "http":
		port = 80
	}
	upath = u.Path
	if upath == "" {
		upath = "/"
	}
	// Resolve dot segments so "/v0/../admin" cannot slip through a "/v0/*"
	// prefix allow; the server would resolve it to "/admin".
	upath = gopath.Clean(upath)
	return host, port, upath, nil
}

// pathMatch matches a rule path pattern against a cleaned URL path: exact, or
// a trailing "/*" that matches the prefix itself and everything under it.
func pathMatch(pattern, upath string) bool {
	if strings.HasSuffix(pattern, "/*") {
		prefix := pattern[:len(pattern)-2] // "/v0/*" -> "/v0"
		return upath == prefix || strings.HasPrefix(upath, prefix+"/")
	}
	return upath == pattern
}

// hostMatch matches a rule host against a connection host: exact, or a leading
// "*." wildcard that matches one-or-more leading labels.
func hostMatch(rule, host string) bool {
	if host == "" {
		return false
	}
	rule, host = strings.ToLower(rule), strings.ToLower(host)
	if rule == host {
		return true
	}
	if strings.HasPrefix(rule, "*.") {
		suffix := rule[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return false
}

// DecideFileWrite returns the verdict for writing or deleting path. The MOST
// SPECIFIC (longest) matching subtree rule wins - mirroring the kernel's LPM
// semantics, so deny /work/.git applies inside allow /work - and on equal
// specificity a deny wins. With no match, the file-write default applies.
func (p *Policy) DecideFileWrite(path string) (Action, string) {
	return p.harden(p.decideFileWrite(path))
}

func (p *Policy) decideFileWrite(path string) (Action, string) {
	// Canonicalize before subtree matching so dot segments cannot make a path
	// sit lexically under an allowed prefix while resolving elsewhere on disk
	// ("/work/../etc/x" is judged as "/etc/x"), mirroring splitURL's Clean.
	// A relative path has no stable subtree identity: held fail-closed.
	// Audit finding enforcer/policy:DecideFileWrite:no-lexical-normalization-
	// traversal (run-4). Clean is lexical only; symlink resolution remains the
	// kernel tier's job.
	path = gopath.Clean(path)
	if !strings.HasPrefix(path, "/") {
		return Quarantine, "file: non-absolute path"
	}
	best := -1
	var act Action
	for _, r := range p.File {
		rp := gopath.Clean(r.Path)
		if !underPath(rp, path) {
			continue
		}
		l := len(strings.TrimSuffix(rp, "/"))
		if l > best || (l == best && r.Action == Deny) {
			best, act = l, r.Action
		}
	}
	if best >= 0 {
		return act, "file: protected subtree"
	}
	return p.Defaults.FileWrite, "file: default"
}

// DecideFileRead returns the verdict for READING path. Reads are not
// write-gated (coercive-lite is write+egress governance); the one read control
// in the model is the Confidential seal: a FileRule with Confidential set names
// a concrete file a watched process must not read, and the kernel enforces it
// at open/mmap/fd-pass. This function gives the logic layer (the ACS guardian,
// the no-op backend) the same verdict, so a guardian-only deployment honors the
// seal too. Longest-match like DecideFileWrite; only a matching Confidential
// rule denies, keeping plain deny subtrees write-only in kernel parity.
func (p *Policy) DecideFileRead(path string) (Action, string) {
	return p.harden(p.decideFileRead(path))
}

func (p *Policy) decideFileRead(path string) (Action, string) {
	path = gopath.Clean(path)
	if !strings.HasPrefix(path, "/") {
		return Quarantine, "file: non-absolute path"
	}
	best, confidential := -1, false
	for _, r := range p.File {
		rp := gopath.Clean(r.Path)
		if !underPath(rp, path) {
			continue
		}
		l := len(strings.TrimSuffix(rp, "/"))
		if l > best {
			best, confidential = l, r.Confidential
		}
	}
	if best >= 0 && confidential {
		return Deny, "file: read-confidential seal"
	}
	return Allow, "file: read (not write-gated)"
}

// underPath reports whether target is prefix itself or a path beneath it.
func underPath(prefix, target string) bool {
	if prefix == target {
		return true
	}
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	return strings.HasPrefix(target, prefix)
}

// GovernsMemory reports whether this policy declares any memory-namespace grant.
// When it does, memory targets are authorized against it fail-closed; when it
// does not, the policy simply does not speak to memory, and the caller treats an
// ungranted target as unverified rather than refused. That keeps a policy written
// before namespace grants existed behaving exactly as it did, while a policy that
// adds even one memory rule opts that agent into enforced namespace scoping.
func (p *Policy) GovernsMemory() bool { return p != nil && len(p.Memory) > 0 }

// DecideMemory returns the verdict for an agent writing the memory target (a
// "<provider>:<namespace>" string). The most specific (longest literal) matching
// rule wins, a deny beats an allow of equal specificity, and with no match the
// verdict is Deny: a namespace the owner never granted is refused, so the grant
// is an allow-list, not a deny-list. Unlike the file and egress verdicts this is
// a pure authorization check, independent of enforcement posture, so it is not
// hardened - an owner's namespace grant means the same under observe as guard.
func (p *Policy) DecideMemory(target string) (Action, string) {
	best := -1
	act := Deny
	for _, r := range p.Memory {
		lit, ok := memoryMatch(r.Target, target)
		if !ok {
			continue
		}
		if lit > best || (lit == best && r.Action == Deny) {
			best, act = lit, r.Action
		}
	}
	if best >= 0 {
		return act, "memory: namespace grant"
	}
	return Deny, "memory: no grant (default deny)"
}

// memoryMatch reports whether rule matches target and, if so, the length of the
// rule's literal (non-wildcard) part, so a more specific grant outranks a broad
// one. "*" matches everything (literal length 0); "mem0:*" matches any target
// beginning "mem0:" (literal length 5); otherwise an exact match is required.
func memoryMatch(rule, target string) (int, bool) {
	if rule == "*" {
		return 0, true
	}
	if strings.HasSuffix(rule, "*") {
		prefix := rule[:len(rule)-1]
		if strings.HasPrefix(target, prefix) {
			return len(prefix), true
		}
		return 0, false
	}
	if rule == target {
		return len(rule), true
	}
	return 0, false
}
