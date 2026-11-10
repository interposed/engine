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
	"strings"

	"github.com/interposed/core/enforcer"
)

// Action is a rule or default verdict.
type Action string

const (
	Allow      Action = "allow"      // permit, recorded in the policy allow list
	Deny       Action = "deny"       // refuse, recorded in the policy deny list
	Quarantine Action = "quarantine" // not in allow or deny: held fail-closed, pending resolution (allow/deny by the session operator, or escalate to another decision-maker)
)

func (a Action) valid() bool { return a == Allow || a == Deny || a == Quarantine }

// Posture is the enforcement posture for policy denials.
type Posture string

const (
	Enforce Posture = "enforce" // a policy deny blocks
	Observe Posture = "observe" // a policy deny is recorded and allowed through
)

// Policy is a named, versioned rule set. Profiles are named sub-policies (for
// example per tier or per agent) resolved by name; a profile inherits the
// parent's Defaults and Posture unless it sets its own.
type Policy struct {
	Version  int                `yaml:"version" json:"version"`
	Name     string             `yaml:"name" json:"name"`
	Posture  Posture            `yaml:"posture" json:"posture"`
	Defaults Defaults           `yaml:"defaults" json:"defaults"`
	Egress   []EgressRule       `yaml:"egress" json:"egress"`
	Exec     []ExecRule         `yaml:"exec" json:"exec"`
	File     []FileRule         `yaml:"file" json:"file"`
	Profiles map[string]*Policy `yaml:"profiles,omitempty" json:"profiles,omitempty"`
}

// Defaults are the fall-through verdicts when no rule matches. The safe values
// are deny for egress and file writes and quarantine for exec (an unknown binary
// is held fail-closed, pending resolution); an empty Defaults block is
// normalized to those by Normalize, never to allow.
type Defaults struct {
	Exec      Action `yaml:"exec" json:"exec"`
	FileWrite Action `yaml:"file_write" json:"file_write"`
	Egress    Action `yaml:"egress" json:"egress"`
}

// EgressRule matches an outbound connection. A rule matches when every field it
// sets matches: Host is a DNS name (exact, or a leading "*." wildcard), CIDR is
// an IP range, Port is a destination port (0 = any). Host and CIDR are mutually
// exclusive within one rule.
type EgressRule struct {
	Action Action `yaml:"action" json:"action"`
	Host   string `yaml:"host,omitempty" json:"host,omitempty"`
	CIDR   string `yaml:"cidr,omitempty" json:"cidr,omitempty"`
	Port   int    `yaml:"port,omitempty" json:"port,omitempty"`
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
// and deletes gated (Action quarantine or deny); reads are not gated by this rule.
type FileRule struct {
	Action Action `yaml:"action" json:"action"`
	Path   string `yaml:"path" json:"path"`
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
	if p.Defaults.Exec == "" {
		p.Defaults.Exec = Quarantine
	}
	if p.Defaults.FileWrite == "" {
		p.Defaults.FileWrite = Deny
	}
	if p.Defaults.Egress == "" {
		p.Defaults.Egress = Deny
	}
	for _, sub := range p.Profiles {
		if sub.Posture == "" {
			sub.Posture = p.Posture
		}
		if sub.Defaults == (Defaults{}) {
			sub.Defaults = p.Defaults
		}
		sub.Normalize()
	}
}

// Validate reports the first structural problem, or nil. A nil or empty policy
// is invalid: the core refuses to run on a policy it cannot read, rather than
// fall open.
func (p *Policy) Validate() error {
	if p == nil {
		return fmt.Errorf("policy: nil")
	}
	if !p.Posture.validPosture() {
		return fmt.Errorf("policy %q: invalid posture %q", p.Name, p.Posture)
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
		}
		if r.Port < 0 || r.Port > 65535 {
			return fmt.Errorf("egress[%d]: port %d out of range", i, r.Port)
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
	for name, sub := range p.Profiles {
		if err := sub.Validate(); err != nil {
			return fmt.Errorf("profile %q: %w", name, err)
		}
	}
	return nil
}

func (ps Posture) validPosture() bool { return ps == Enforce || ps == Observe }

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
func (p *Policy) DecideExec(id enforcer.FileID, path string) (Action, string) {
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
// optional resolved host. Deny rules are evaluated before allow rules so a deny
// cannot be shadowed, mirroring the kernel floor. A nil ip with a host matches
// host rules only.
func (p *Policy) DecideEgress(ip net.IP, port int, host string) (Action, string) {
	// deny first
	for _, r := range p.Egress {
		if r.Action == Deny && r.matches(ip, port, host) {
			return Deny, "egress: deny rule"
		}
	}
	for _, r := range p.Egress {
		if r.Action != Deny && r.matches(ip, port, host) {
			return r.Action, "egress: rule"
		}
	}
	return p.Defaults.Egress, "egress: default"
}

func (r EgressRule) matches(ip net.IP, port int, host string) bool {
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

// DecideFileWrite returns the verdict for writing or deleting path. A protected
// subtree's own Action applies; otherwise the file-write default applies.
func (p *Policy) DecideFileWrite(path string) (Action, string) {
	for _, r := range p.File {
		if underPath(r.Path, path) {
			return r.Action, "file: protected subtree"
		}
	}
	return p.Defaults.FileWrite, "file: default"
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
