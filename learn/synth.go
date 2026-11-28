package learn

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	gopath "path"
	"sort"
	"strings"
	"time"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/ingress"
	"github.com/interposed/engine/observe"
	"github.com/interposed/engine/policy"
)

// Rule families a proposal can add to.
const (
	FamilyExec   = "exec"
	FamilyFile   = "file"
	FamilyEgress = "egress"
	// FamilyIngress is the inbound family. Its rules are detect-only: they say
	// what is inside the profile, and nothing blocks on them.
	FamilyIngress = "ingress"

	// PublicPeersForAny is how many distinct public sources a port must have
	// been reached from before the synthesizer treats it as public-facing and
	// suggests "from: any". At or below it, public sources on a port are a
	// scan or a mistake until the owner says otherwise.
	PublicPeersForAny = 20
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
	// Ingress is an inbound rule. It is detect-only: it widens what counts as
	// normal, it never opens or closes a port.
	Ingress *policy.IngressRule `json:"ingress,omitempty"`
	// Note says anything the owner should know before ticking the rule - today,
	// that a file rule names a directory and covers everything under it.
	Note     string     `json:"note,omitempty"`
	Evidence []Evidence `json:"evidence"`
	// Band grades the evidence: BandStrong, BandLow (seen once or twice on one
	// day) or BandTemp (built from names that never repeat). Nothing is cut off
	// by a minimum (owner decision): weak rules are shown, graded, and not
	// suggested.
	Band string `json:"band"`
	// Suggested is whether a review screen should tick the rule by default:
	// strong evidence only.
	Suggested bool `json:"suggested"`
}

// Evidence bands.
const (
	BandStrong = "strong"
	BandLow    = "low"
	BandTemp   = "temp"
)

// lowEvidenceCount and unnamedFoldAt are the grading and folding points. They
// decide how a rule is shown, never whether it exists.
const (
	lowEvidenceCount = 3
	unnamedFoldAt    = 5 // more than this many unnamed addresses on one port for one subject fold into one held entry
)

// bandOf grades a rule's evidence.
func bandOf(evs []Evidence, temp bool) string {
	if temp {
		return BandTemp
	}
	var n uint64
	days := 0
	for _, e := range evs {
		n += e.Count
		if e.Days > days {
			days = e.Days
		}
	}
	if n < lowEvidenceCount && days <= 1 {
		return BandLow
	}
	return BandStrong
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

	// netFacing is the subjects that accept connections from off the machine,
	// derived from the facts by Synthesize, Readiness and Assess.
	netFacing map[string]bool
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

// reasonOwnerList is the hold-back reason for something on the never-propose
// list the owner signed into the policy.
func reasonOwnerList(entry string) string {
	return "never proposed: on this policy's own never-propose list (" + entry + ")"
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
	c, family, reason = classifyFact(f, pol, o)
	if c == classPropose && observe.IsSessionUnit(factUnit(f)) {
		return classHeld, family, reasonSession
	}
	return c, family, reason
}

// reasonSession holds back whatever a person did in a login session: it is
// shown so an install or a build is visible, but an admin's shell is not a
// workload and never becomes a rule.
const reasonSession = "never proposed: done by a person in a login session, not by a service"

func classifyFact(f *Fact, pol *policy.Policy, o Options) (c class, family, reason string) {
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
		if e := pol.NeverProposePath(gopath.Clean(path)); e != "" {
			return classHeld, FamilyExec, reasonOwnerList(e)
		}
		if shells[gopath.Base(path)] && o.netFacing[f.Subject] {
			return classHeld, FamilyExec, "never proposed: a shell started by a service that accepts network connections"
		}
		if !strings.HasPrefix(path, "/") {
			return classHeld, FamilyExec, "never proposed: the path did not resolve"
		}
		if !strings.HasSuffix(why, "default") {
			return classHeld, FamilyExec, "the policy explicitly refuses this (" + why + ")"
		}
		return classPropose, FamilyExec, ""

	case KindFileWrite:
		// Pseudo targets first: an anon inode or a /proc file is noise in
		// any mount namespace, and must not show up as a held-back path.
		path := gopath.Clean(f.Object.Path)
		if !strings.HasPrefix(f.Object.Path, "/") {
			return classIgnored, FamilyFile, ""
		}
		for _, p := range pseudoFS {
			if under(p, path) {
				return classIgnored, FamilyFile, ""
			}
		}
		if f.Object.NS != "" {
			return classHeld, FamilyFile, reasonForeignNS
		}
		act, why := pol.DecideFileWrite(path)
		if act == policy.Allow {
			return classCovered, FamilyFile, ""
		}
		if f.Fold == FoldTempRoot {
			return classHeld, FamilyFile, "files with names that never repeat, written directly in " + path + ": allowing them means allowing " + path + " itself"
		}
		if r := neverProposeWrite(path, o.StateDir); r != "" {
			return classHeld, FamilyFile, r
		}
		if e := pol.NeverProposePath(path); e != "" {
			return classHeld, FamilyFile, reasonOwnerList(e)
		}
		if !strings.HasSuffix(why, "default") {
			return classHeld, FamilyFile, "the policy explicitly refuses this (" + why + ")"
		}
		return classPropose, FamilyFile, ""

	case KindAccept:
		if f.Object.NS != "" {
			return classHeld, FamilyIngress, "seen inside a container or another network namespace: the port is not this host's"
		}
		if f.Object.Src == ingress.FromLoopback || f.Object.Src == "" || f.Object.Port <= 0 {
			// A port reached only from this machine is local plumbing. It is
			// left out of the ingress rules altogether.
			return classIgnored, FamilyIngress, ""
		}
		v := ingress.DecideClass(pol.Ingress, f.Object.Port, f.Object.Src, factPeers(f), factUnit(f))
		if v.Covered() {
			return classCovered, FamilyIngress, ""
		}
		if v.Matched {
			return classHeld, FamilyIngress, "the policy explicitly refuses this (" + v.Rule + ")"
		}
		if _, _, held, ok := ingressRuleOf(f); !ok {
			return classHeld, FamilyIngress, held
		}
		return classPropose, FamilyIngress, ""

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
		if e := pol.NeverProposeDest(ip, f.Object.Host); e != "" {
			return classHeld, FamilyEgress, reasonOwnerList(e)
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
// one address (on any port: see below). A rule broader than its evidence is a rule the
// owner did not really approve.
func ruleFor(family string, f *Fact) ProposedRule {
	pr := ProposedRule{Family: family}
	switch family {
	case FamilyExec:
		pr.Exec = &policy.ExecRule{Action: policy.Allow, Path: f.Object.Path}
	case FamilyFile:
		pr.File = &policy.FileRule{Action: policy.Allow, Path: gopath.Clean(f.Object.Path)}
		switch {
		case f.Fold == FoldTempName:
			pr.Note = "temp files: names that never repeat (temp, swap, random, digest) were folded into their directory, so this rule covers every file under it"
		case f.Dir:
			pr.Note = "a runtime directory: this rule covers every file under it, because the files written there have names that do not repeat"
		}
	case FamilyIngress:
		r, note, _, _ := ingressRuleOf(f)
		pr.Ingress, pr.Note = &r, note
	case FamilyEgress:
		// A destination is proposed as a host with no port, the way an owner
		// writes one by hand: the name (or the address) is what gets reviewed,
		// and the rule covers every port on it.
		er := &policy.EgressRule{Action: policy.Allow}
		if f.Object.Proto == ProtoLoopback {
			er.CIDR = f.Object.IP
			pr.Note = "loopback, every port: local services reach each other on ports that do not repeat, so this one rule covers connections to this machine itself"
		} else if f.Object.Host != "" {
			er.Host = f.Object.Host
		} else if ip := net.ParseIP(f.Object.IP); ip != nil {
			// An address with no name is an exact host:<ip> rule, not a CIDR:
			// it names the one address that was seen.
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
		if family == FamilyIngress {
			return fmt.Sprintf("port %d (inside a container or another network namespace)", f.Object.Port)
		}
		return f.Object.Path + " (inside a container or private mount namespace)"
	}
	if family == FamilyFile {
		if f.Fold == FoldTempRoot {
			return gopath.Clean(f.Object.Path) + " (files directly in it)"
		}
		return gopath.Clean(f.Object.Path)
	}
	if family == FamilyIngress {
		// The workload is part of what an inbound rule covers, so two units
		// on one port are two lines.
		r, _, _, ok := ingressRuleOf(f)
		if ok {
			return ingressObject(r)
		}
		return ingressObject(policy.IngressRule{Port: f.Object.Port, From: f.Object.Src, To: r.To})
	}
	if family == FamilyEgress && f.Object.Proto != ProtoLoopback {
		// One rule per destination, whatever ports it was reached on.
		if f.Object.Host != "" {
			return f.Object.Host
		}
		if ip := net.ParseIP(f.Object.IP); ip != nil {
			return ip.String()
		}
	}
	return f.Object.Key()
}

// addEvidence appends ev, or folds it into the entry the same subject already
// has: one service reaching one host on two ports is one line of evidence.
func addEvidence(evs []Evidence, ev Evidence) []Evidence {
	for i := range evs {
		e := &evs[i]
		if e.Subject != ev.Subject {
			continue
		}
		e.Count += ev.Count
		if ev.Days > e.Days {
			e.Days = ev.Days
		}
		if ev.First.Before(e.First) {
			e.First = ev.First
		}
		if ev.Last.After(e.Last) {
			e.Last = ev.Last
		}
		e.Samples = append(e.Samples, ev.Samples...)
		return evs
	}
	return append(evs, ev)
}

var familyOrder = map[string]int{FamilyEgress: 0, FamilyIngress: 1, FamilyExec: 2, FamilyFile: 3}

// shells are the programs whose start by a network-facing service is the
// classic sign of a break-in, not a behaviour to add to its profile.
var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "ksh": true,
	"fish": true, "busybox": true, "csh": true, "tcsh": true}

// netFacing returns the subjects that accepted a connection from somewhere
// other than this machine.
func netFacing(facts []Fact) map[string]bool {
	out := map[string]bool{}
	for i := range facts {
		f := &facts[i]
		if f.Kind == KindAccept && f.Object.Src != "" && f.Object.Src != ingress.FromLoopback {
			out[f.Subject] = true
		}
	}
	return out
}

// factPeers parses the peer addresses an inbound fact remembers.
func factPeers(f *Fact) []netip.Addr {
	out := make([]netip.Addr, 0, len(f.Peers))
	for _, s := range f.Peers {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// factUnit is the systemd unit an inbound fact's subject names, or "".
func factUnit(f *Fact) string { return strings.TrimPrefix(unitOnly(f.Subject), "unit:") }

func unitOnly(subject string) string {
	if strings.HasPrefix(subject, "unit:") {
		return subject
	}
	return ""
}

// ingressRuleOf builds the rule that would cover an inbound fact, and a note
// for the owner. ok is false when no rule may be suggested, with the reason.
func ingressRuleOf(f *Fact) (r policy.IngressRule, note, held string, ok bool) {
	r = policy.IngressRule{Action: ingress.Allow, Port: f.Object.Port, Proto: "tcp"}
	if u := factUnit(f); u != "" {
		r.To = "unit:" + u
	}
	peers := factPeers(f)
	switch f.Object.Src {
	case ingress.FromPublic:
		n := len(f.Peers)
		if f.PeersN > n {
			n = f.PeersN
		}
		if n <= PublicPeersForAny && !f.PeersMore {
			return r, "", fmt.Sprintf("only %d public source(s) connected to this port: a scan or a mistake until you say otherwise", n), false
		}
		r.From = ingress.FromAny
		return r, "a public-facing port: many different public sources connected, so the rule is from anywhere and never a list of addresses", "", true
	case ingress.FromPrivate, ingress.FromLinkLocal:
		from, err := ingress.Covering(f.Object.Src, peers)
		if err != nil || f.PeersMore {
			from = f.Object.Src
		}
		r.From = from
		if from != f.Object.Src {
			note = "every source seen was inside this one range"
		}
		return r, note, "", true
	}
	return r, "", "", false
}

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
	temp := map[string]bool{}
	held := map[string]*HeldBack{}
	o.netFacing = netFacing(facts)
	unnamed := unnamedPerPort(facts, w)
	for i := range facts {
		f := &facts[i]
		ev, ok := windowed(f, w)
		if !ok {
			continue
		}
		p.Window.Facts++
		c, family, reason := classify(f, pol, o)
		obj := objectOf(family, f)
		if c == classPropose && family == FamilyEgress && f.Object.Host == "" && f.Object.Proto != ProtoLoopback &&
			unnamed[f.Subject+"|"+fmt.Sprint(f.Object.Port)] > unnamedFoldAt {
			// Many addresses with no name on one port (a CDN, a pool): one held
			// entry, not one host:<ip> rule per address.
			c, obj = classHeld, fmt.Sprintf("addresses with no DNS name, port %d", f.Object.Port)
			reason = "many addresses with no DNS name on one port (a CDN or a pool): name the destination by hand, or allow its range"
		}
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
			if family == FamilyEgress {
				r.Evidence = addEvidence(r.Evidence, ev)
			} else {
				r.Evidence = append(r.Evidence, ev)
			}
			if f.Fold == FoldTempName {
				temp[id] = true
			}
		}
	}
	for id, r := range rules {
		r.Band = bandOf(r.Evidence, temp[id])
		r.Suggested = r.Band == BandStrong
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
		if r.Egress.Port == 0 {
			return r.Egress.Host
		}
		return fmt.Sprintf("%s:%d", r.Egress.Host, r.Egress.Port)
	case r.Ingress != nil:
		return ingressObject(*r.Ingress)
	}
	return ""
}

// ingressObject is an inbound rule's target as text: "port 443 from any to
// unit:web.service".
func ingressObject(r policy.IngressRule) string {
	from := r.From
	if from == "" {
		from = ingress.FromAny
	}
	s := fmt.Sprintf("port %d from %s", r.Port, from)
	if r.To != "" {
		s += " to " + r.To
	}
	return s
}

// Object renders the rule's target as text ("api.stripe.com:443", a path).
func (r ProposedRule) Object() string { return ruleObject(r) }

// Readiness answers "what would enforce block right now": the number of
// distinct behaviours seen in the window that the policy does not allow. It
// counts held-back behaviours too - enforce would block those as well. When it
// reaches zero and stays there, moving to enforce will not break the workload.
func Readiness(facts []Fact, pol *policy.Policy, w Window, o Options) int {
	n := 0
	o.netFacing = netFacing(facts)
	for i := range facts {
		f := &facts[i]
		if _, ok := windowed(f, w); !ok {
			continue
		}
		if f.Kind == KindAccept {
			continue // inbound rules are detect-only: enforce blocks nothing there
		}
		if c, _, _ := classify(f, pol, o); c == classHeld || c == classPropose {
			n++
		}
	}
	return n
}

// Assessment is what the policy says about one fact, for a caller that is not
// building a proposal: the daemon deciding whether a behaviour is outside the
// applied profile.
type Assessment struct {
	Covered bool   // the policy allows it
	Ignored bool   // noise, or local plumbing: never a detection
	Held    bool   // outside the policy, and never proposed (the high-severity case)
	Family  string // exec | file | egress | ingress
	Reason  string // why it is held back, when it is
}

// Assess classifies one fact against the policy with the same code a proposal
// uses, so "outside the profile" and "would be proposed" can never disagree.
// netFacing says whether the fact's subject accepts connections from off the
// machine (Table.NetFacing), which is what makes a shell it starts a held-back
// behaviour.
func Assess(f *Fact, netFacing bool, pol *policy.Policy, o Options) Assessment {
	o.netFacing = map[string]bool{f.Subject: netFacing}
	c, family, reason := classify(f, pol, o)
	return Assessment{Covered: c == classCovered, Ignored: c == classIgnored, Held: c == classHeld, Family: family, Reason: reason}
}

// unnamedPerPort counts, per subject and port, the distinct unnamed non-loopback
// destinations in the window.
func unnamedPerPort(facts []Fact, w Window) map[string]int {
	out := map[string]int{}
	for i := range facts {
		f := &facts[i]
		if f.Kind != KindConnect || f.Object.Host != "" || f.Object.Proto == ProtoLoopback {
			continue
		}
		if _, ok := windowed(f, w); !ok {
			continue
		}
		out[f.Subject+"|"+fmt.Sprint(f.Object.Port)]++
	}
	return out
}
