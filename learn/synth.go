package learn

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	gopath "path"
	"sort"
	"strings"
	"time"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// Rule families a proposal can add to.
const (
	FamilyExec   = "exec"
	FamilyFile   = "file"
	FamilyEgress = "egress"
)

// Window bounds which days of evidence a proposal draws on. A zero From or To
// is open on that side. Granularity is the UTC calendar day.
type Window struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

func (w Window) hasDay(day string) bool {
	if !w.From.IsZero() && day < dayOf(w.From) {
		return false
	}
	if !w.To.IsZero() && day > dayOf(w.To) {
		return false
	}
	return true
}

// Evidence is why a rule is proposed: one subject's history with the object.
type Evidence struct {
	Subject string    `json:"subject"`
	Stable  bool      `json:"stable"` // false: the subject is only a process name
	Count   uint64    `json:"count"`
	Days    int       `json:"days"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Samples []uint64  `json:"samples,omitempty"` // seq numbers in the record chain
}

// ProposedRule is one rule the synthesizer suggests. Exactly one of Exec, File
// and Egress is set, matching Family.
type ProposedRule struct {
	ID     string             `json:"id"`
	Family string             `json:"family"`
	Exec   *policy.ExecRule   `json:"exec,omitempty"`
	File   *policy.FileRule   `json:"file,omitempty"`
	Egress *policy.EgressRule `json:"egress,omitempty"`
	// Note says anything the owner should know before ticking the rule - today,
	// that a file rule names a directory and covers everything under it.
	Note     string     `json:"note,omitempty"`
	Evidence []Evidence `json:"evidence"`
}

// HeldBack is something that was seen and is outside the policy, but that the
// synthesizer will not propose a rule for. It is shown so the owner knows it
// happened; allowing it is a decision to write by hand.
type HeldBack struct {
	Family   string     `json:"family"`
	Object   string     `json:"object"`
	Reason   string     `json:"reason"`
	Evidence []Evidence `json:"evidence"`
}

// WindowInfo states what a proposal was built from, including what it did not
// see.
type WindowInfo struct {
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Records  uint64    `json:"records"`
	Facts    int       `json:"facts"`
	Gaps     uint64    `json:"gaps"`
	Overflow uint64    `json:"overflow"`
}

// Proposal is a set of suggested rules against one exact policy.
type Proposal struct {
	Version int       `json:"proposal"`
	ID      string    `json:"id"`
	Node    string    `json:"node,omitempty"`
	Created time.Time `json:"created"`
	// BasePolicySHA256 is the policy this was computed against. A proposal is
	// only valid for that policy; Merge refuses any other.
	BasePolicySHA256 string         `json:"base_policy_sha256"`
	Window           WindowInfo     `json:"window"`
	Rules            []ProposedRule `json:"rules"`
	HeldBack         []HeldBack     `json:"held_back"`
	// Ignored counts facts dropped as noise (writes to kernel pseudo
	// filesystems); they are neither proposed nor held back.
	Ignored int `json:"ignored"`
}

// Options carries what the synthesizer needs beyond facts and policy.
type Options struct {
	// StateDir is the daemon's own state directory. Writes into it are never
	// proposed: a workload that can write the daemon's policy or keys can
	// rewrite its own rules.
	StateDir string
}

// pseudoFS are kernel-backed trees. A write there is an ioctl-like poke at the
// kernel, not a file the file-write rules govern in any useful way, so it is
// noise in a profile.
var pseudoFS = []string{"/proc", "/sys", "/dev"}

// systemTrees are never proposed as writable: a rule allowing writes into
// system configuration or system binaries is how a foothold becomes
// persistence, and an owner who really needs it should write it by hand.
var systemTrees = []string{"/etc", "/usr", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/root",
	"/var/spool/cron", "/var/spool/at", "/var/lib/systemd"}

// loginFiles are basenames that decide who can log in or what runs at login,
// wherever they sit. A write to one is never proposed.
var loginFiles = map[string]bool{
	"authorized_keys": true, "authorized_keys2": true, ".bashrc": true, ".bash_profile": true,
	".bash_login": true, ".profile": true, ".zshrc": true, ".zprofile": true, ".zshenv": true,
	".rhosts": true, ".k5login": true,
}

// neverProposeWrite reports why a write path must not be proposed, or "".
func neverProposeWrite(path, stateDir string) string {
	if stateDir != "" && under(gopath.Clean(stateDir), path) {
		return "never proposed: the daemon's own state directory"
	}
	for _, p := range systemTrees {
		if under(p, path) {
			return "never proposed: a system tree (" + p + ")"
		}
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == ".ssh" || seg == ".gnupg" {
			return "never proposed: a credential directory (" + seg + ")"
		}
	}
	if loginFiles[gopath.Base(path)] {
		return "never proposed: a login or shell start-up file"
	}
	return ""
}

const reasonForeignNS = "never proposed: the path is inside a container or a private mount namespace, so it does not name a file on this machine"

func under(prefix, p string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// neverProposeEgress reports whether a destination must not be proposed.
// Link-local addresses are where cloud metadata services live; an allow there
// hands a workload the machine's own credentials.
func neverProposeEgress(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if ip.IsLinkLocalUnicast() {
		return "never proposed: link-local address (cloud metadata lives here)"
	}
	if v4 := ip.To4(); v4 == nil && len(ip) == net.IPv6len {
		// NAT64 64:ff9b::/96 and 6to4 2002::/16 wrapping 169.254/16, the same
		// forms the kernel floor checks.
		if ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b && ip[12] == 169 && ip[13] == 254 {
			return "never proposed: NAT64 form of a link-local address"
		}
		if ip[0] == 0x20 && ip[1] == 0x02 && ip[2] == 169 && ip[3] == 254 {
			return "never proposed: 6to4 form of a link-local address"
		}
	}
	return ""
}

// DecideEgress is the policy's verdict for a destination as the learn loop
// sees one: an address, a port, and a name when a DNS answer gave one.
//
// The policy matches a host rule against the NAME it is given, so a rule that
// pins one address (host: 8.8.8.8) only matches when the address itself is
// passed as the name. A destination is therefore judged twice - by its name,
// then by its address literal - and is allowed if either rule set allows it,
// unless an explicit deny or quarantine rule decided the first answer: a
// written refusal is never overridden by an address rule.
func DecideEgress(pol *policy.Policy, ip net.IP, port int, host string) (policy.Action, string) {
	act, why := pol.DecideEgress(ip, port, host)
	if act == policy.Allow || ip == nil {
		return act, why
	}
	lit := ip.String()
	if lit == host {
		return act, why
	}
	act2, why2 := pol.DecideEgress(ip, port, lit)
	explicit := !strings.HasSuffix(why, "default")
	switch {
	case act2 == policy.Allow && !explicit:
		return act2, why2
	case !explicit && !strings.HasSuffix(why2, "default"):
		return act2, why2 // an explicit refusal of the address itself
	}
	return act, why
}

// class is what the synthesizer decided about one fact.
type class int

const (
	classCovered class = iota // the policy already allows it
	classIgnored              // noise
	classHeld                 // outside policy, never proposed
	classPropose              // outside policy, a rule is proposed
)

// classify decides one fact against the policy. It is the single place the
// propose / hold-back / ignore decision lives, shared by Synthesize and
// Readiness so the two can never disagree.
func classify(f *Fact, pol *policy.Policy, o Options) (c class, family, reason string) {
	switch f.Kind {
	case KindExec:
		if f.Object.NS != "" {
			return classHeld, FamilyExec, reasonForeignNS
		}
		path := f.Object.Path
		var id enforcer.FileID
		if f.Object.ID != nil {
			id = enforcer.FileID{Dev: f.Object.ID.Dev, Ino: f.Object.ID.Ino}
		}
		act, why := pol.DecideExec(id, path)
		if act == policy.Allow {
			return classCovered, FamilyExec, ""
		}
		if id.Zero() {
			return classHeld, FamilyExec, "never proposed: the binary has no stable on-disk identity (memfd or deleted file)"
		}
		if !strings.HasPrefix(path, "/") {
			return classHeld, FamilyExec, "never proposed: the path did not resolve"
		}
		if !strings.HasSuffix(why, "default") {
			return classHeld, FamilyExec, "the policy explicitly refuses this (" + why + ")"
		}
		return classPropose, FamilyExec, ""

	case KindFileWrite:
		if f.Object.NS != "" {
			return classHeld, FamilyFile, reasonForeignNS
		}
		path := gopath.Clean(f.Object.Path)
		if !strings.HasPrefix(path, "/") {
			return classIgnored, FamilyFile, ""
		}
		for _, p := range pseudoFS {
			if under(p, path) {
				return classIgnored, FamilyFile, ""
			}
		}
		act, why := pol.DecideFileWrite(path)
		if act == policy.Allow {
			return classCovered, FamilyFile, ""
		}
		if r := neverProposeWrite(path, o.StateDir); r != "" {
			return classHeld, FamilyFile, r
		}
		if !strings.HasSuffix(why, "default") {
			return classHeld, FamilyFile, "the policy explicitly refuses this (" + why + ")"
		}
		return classPropose, FamilyFile, ""

	case KindConnect:
		if f.Object.Proto == ProtoLoopback {
			probe := net.ParseIP("127.0.0.1")
			if f.Object.IP == LoopbackV6 {
				probe = net.IPv6loopback
			}
			// Port 0 is matched only by a rule with no port, which is what a
			// loopback rule is: covered means the whole range is allowed.
			act, why := pol.DecideEgress(probe, 0, "")
			if act == policy.Allow {
				return classCovered, FamilyEgress, ""
			}
			if !strings.HasSuffix(why, "default") {
				return classHeld, FamilyEgress, "the policy explicitly refuses this (" + why + ")"
			}
			return classPropose, FamilyEgress, ""
		}
		ip := net.ParseIP(f.Object.IP)
		act, why := DecideEgress(pol, ip, f.Object.Port, f.Object.Host)
		if act == policy.Allow {
			return classCovered, FamilyEgress, ""
		}
		if f.Held != "" {
			return classHeld, FamilyEgress, f.Held
		}
		if r := neverProposeEgress(ip); r != "" {
			return classHeld, FamilyEgress, r
		}
		if ip == nil && f.Object.Host == "" {
			return classIgnored, FamilyEgress, ""
		}
		if !strings.HasSuffix(why, "default") {
			return classHeld, FamilyEgress, "the policy explicitly refuses this (" + why + ")"
		}
		return classPropose, FamilyEgress, ""
	}
	return classIgnored, "", ""
}

// windowed returns the fact's evidence restricted to the window, and false when
// the fact has no activity in it.
func windowed(f *Fact, w Window) (Evidence, bool) {
	var count uint64
	days := 0
	for d, n := range f.ByDay {
		if w.hasDay(d) {
			count += n
			days++
		}
	}
	if count == 0 {
		return Evidence{}, false
	}
	return Evidence{
		Subject: f.Subject, Stable: f.Stable, Count: count, Days: days,
		First: f.First, Last: f.Last, Samples: f.Samples,
	}, true
}

// ruleID is a short stable id for a (family, object) pair, so the same
// suggestion keeps the same id across proposals.
func ruleID(family, object string) string {
	sum := sha256.Sum256([]byte(family + "\x00" + object))
	return "r-" + hex.EncodeToString(sum[:5])
}

// ruleFor builds the narrowest rule that covers a fact. Nothing is generalised:
// an exec rule names one path, a file rule one path, an egress rule one host or
// one address and its port. A rule broader than its evidence is a rule the
// owner did not really approve.
func ruleFor(family string, f *Fact) ProposedRule {
	pr := ProposedRule{Family: family}
	switch family {
	case FamilyExec:
		pr.Exec = &policy.ExecRule{Action: policy.Allow, Path: f.Object.Path}
	case FamilyFile:
		pr.File = &policy.FileRule{Action: policy.Allow, Path: gopath.Clean(f.Object.Path)}
		if f.Dir {
			pr.Note = "a runtime directory: this rule covers every file under it, because the files written there have names that do not repeat"
		}
	case FamilyEgress:
		er := &policy.EgressRule{Action: policy.Allow, Port: f.Object.Port}
		if f.Object.Proto == ProtoLoopback {
			er.CIDR, er.Port = f.Object.IP, 0
			pr.Note = "loopback, every port: local services reach each other on ports that do not repeat, so this one rule covers connections to this machine itself"
		} else if f.Object.Host != "" {
			er.Host = f.Object.Host
		} else if ip := net.ParseIP(f.Object.IP); ip != nil {
			// An address with no name is an exact host:<ip> rule. The policy
			// model keeps port-specific verdicts on host rules; a CIDR rule
			// covers its whole range on every port, which is broader than one
			// observed address and port.
			er.Host = ip.String()
			pr.Note = "an address, not a name: no DNS answer was seen for it, so the rule pins this one address"
		}
		pr.Egress = er
	}
	return pr
}

// objectOf is the grouping key for a fact's object within its family: two
// subjects doing the same thing produce one rule with two pieces of evidence.
func objectOf(family string, f *Fact) string {
	if f.Object.NS != "" {
		return f.Object.Path + " (inside a container or private mount namespace)"
	}
	if family == FamilyFile {
		return gopath.Clean(f.Object.Path)
	}
	return f.Object.Key()
}

var familyOrder = map[string]int{FamilyEgress: 0, FamilyExec: 1, FamilyFile: 2}

// Synthesize returns the proposal for a set of facts against the policy in
// force. It is a pure function: no I/O, no clock. Every fact that is outside
// the policy and not on the never-propose list becomes a rule with its
// evidence; there are no thresholds, so the owner sees everything and decides.
// The caller sets ID, Node, Created and BasePolicySHA256.
func Synthesize(facts []Fact, pol *policy.Policy, w Window, st Stats, o Options) *Proposal {
	p := &Proposal{
		Version:  1,
		Window:   WindowInfo{From: w.From, To: w.To, Records: st.Records, Gaps: st.Gaps, Overflow: st.Overflow},
		Rules:    []ProposedRule{},
		HeldBack: []HeldBack{},
	}
	if p.Window.From.IsZero() {
		p.Window.From = st.From
	}
	if p.Window.To.IsZero() {
		p.Window.To = st.To
	}
	rules := map[string]*ProposedRule{}
	held := map[string]*HeldBack{}
	for i := range facts {
		f := &facts[i]
		ev, ok := windowed(f, w)
		if !ok {
			continue
		}
		p.Window.Facts++
		c, family, reason := classify(f, pol, o)
		obj := objectOf(family, f)
		switch c {
		case classIgnored:
			p.Ignored++
		case classHeld:
			k := family + "\x00" + obj + "\x00" + reason
			h := held[k]
			if h == nil {
				h = &HeldBack{Family: family, Object: obj, Reason: reason}
				held[k] = h
			}
			h.Evidence = append(h.Evidence, ev)
		case classPropose:
			id := ruleID(family, obj)
			r := rules[id]
			if r == nil {
				nr := ruleFor(family, f)
				nr.ID = id
				r = &nr
				rules[id] = r
			}
			r.Evidence = append(r.Evidence, ev)
		}
	}
	for _, r := range rules {
		sort.Slice(r.Evidence, func(i, j int) bool { return r.Evidence[i].Subject < r.Evidence[j].Subject })
		p.Rules = append(p.Rules, *r)
	}
	for _, h := range held {
		sort.Slice(h.Evidence, func(i, j int) bool { return h.Evidence[i].Subject < h.Evidence[j].Subject })
		p.HeldBack = append(p.HeldBack, *h)
	}
	sort.Slice(p.Rules, func(i, j int) bool {
		a, b := p.Rules[i], p.Rules[j]
		if familyOrder[a.Family] != familyOrder[b.Family] {
			return familyOrder[a.Family] < familyOrder[b.Family]
		}
		return ruleObject(a) < ruleObject(b)
	})
	sort.Slice(p.HeldBack, func(i, j int) bool {
		a, b := p.HeldBack[i], p.HeldBack[j]
		if a.Family != b.Family {
			return familyOrder[a.Family] < familyOrder[b.Family]
		}
		if a.Object != b.Object {
			return a.Object < b.Object
		}
		return a.Reason < b.Reason
	})
	return p
}

// ruleObject renders a rule's target for sorting and display.
func ruleObject(r ProposedRule) string {
	switch {
	case r.Exec != nil:
		return r.Exec.Path
	case r.File != nil:
		return r.File.Path
	case r.Egress != nil:
		if r.Egress.Host == "" {
			return r.Egress.CIDR
		}
		return fmt.Sprintf("%s:%d", r.Egress.Host, r.Egress.Port)
	}
	return ""
}

// Object renders the rule's target as text ("api.stripe.com:443", a path).
func (r ProposedRule) Object() string { return ruleObject(r) }

// Readiness answers "what would enforce block right now": the number of
// distinct behaviours seen in the window that the policy does not allow. It
// counts held-back behaviours too - enforce would block those as well. When it
// reaches zero and stays there, moving to enforce will not break the workload.
func Readiness(facts []Fact, pol *policy.Policy, w Window, o Options) int {
	n := 0
	for i := range facts {
		f := &facts[i]
		if _, ok := windowed(f, w); !ok {
			continue
		}
		if c, _, _ := classify(f, pol, o); c == classHeld || c == classPropose {
			n++
		}
	}
	return n
}
