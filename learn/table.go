// Package learn turns observation records into a proposed policy.
//
// It has three parts, each a step further from the raw records:
//
//   - Table folds every record that falls outside the policy into a Fact, so
//     memory is bounded by distinct behaviours, not by traffic.
//   - Synthesize reads the facts and the policy in force and returns a
//     Proposal: the rules that would cover what was seen, each with the
//     evidence behind it, and the things that were seen but must never be
//     proposed automatically.
//   - Merge adds the rules an owner selected to a copy of the policy.
//
// Nothing here enforces. A proposal changes what a machine allows only after
// the owner signs the merged policy through the gate every policy passes.
package learn

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/interposed/engine/observe"
)

// DefaultCap bounds the number of distinct facts kept per node. A workload that
// produces more distinct targets than this needs a person, not a profile; past
// the cap new keys are counted (Overflow) but not stored, and a proposal says so.
const DefaultCap = 50000

// maxDays bounds the per-day history kept on one fact.
const maxDays = 400

// maxSamples is how many record seqs a fact keeps as proof.
const maxSamples = 3

// Kinds the learn loop can turn into a policy rule. Other kinds (signals,
// ptrace, socket creation) have no rule family and are not folded.
const (
	KindExec      = "exec"
	KindFileWrite = "file.write"
	KindConnect   = "net.connect"

	// KindFileDelete is recorded as its own kind and folded as a file write:
	// the policy has one file family, and a file rule governs writing,
	// renaming and removing alike. One path is one fact whichever it was.
	KindFileDelete = "file.delete"

	// KindAccept is an inbound connection the ADR addon saw accepted. Its
	// facts become the ingress rules of a profile.
	KindAccept = "net.accept"
)

// maxFactPeers bounds the distinct peer addresses an inbound fact remembers.
// It only has to tell "a handful" from "many", and find a shared range.
const maxFactPeers = 64

func learnable(kind string) bool {
	return kind == KindExec || kind == KindFileWrite || kind == KindFileDelete || kind == KindConnect || kind == KindAccept
}

// Loopback facts are keyed on the range, not on an address and port.
const (
	LoopbackV4    = "127.0.0.0/8"
	LoopbackV6    = "::1/128"
	ProtoLoopback = "loopback"
)

// volatileRoots are runtime and temp trees. A service writes files there under
// names that never repeat (systemd's ".#<random>" staging files, mkstemp
// names), so a fact per file would be one fact per write and a proposal would
// be a list of names that will never be seen again.
var volatileRoots = []string{"/run", "/tmp", "/var/tmp", "/var/run", "/var/cache"}

// Fold says why a fact's object is not the exact target that was seen.
const (
	FoldRuntime  = "runtime"   // a file inside a subdirectory of a volatile root, folded to that subdirectory
	FoldTempRoot = "temp-root" // a file directly in a volatile root, folded to the root; never proposed
	FoldTempName = "temp-name" // a file whose name never repeats (temp, swap, random, hash, pid), folded to its directory
)

var (
	reHexName  = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reUUIDName = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reDigits   = regexp.MustCompile(`^[0-9]{3,}$`)
	reTmpNum   = regexp.MustCompile(`\.(tmp|temp|part|partial|new|old|bak)\.?[0-9A-Za-z]*$`)
	// A random tail after a separator: 6+ characters mixing letters and digits.
	reRandTail = regexp.MustCompile(`[._-]([0-9A-Za-z]{6,})$`)
	reHasDigit = regexp.MustCompile(`[0-9]`)
	reHasAlpha = regexp.MustCompile(`[A-Za-z]`)
)

// tempName reports whether a file name looks like one that will never repeat:
// editor and swap files, atomic-rename staging names, mkstemp-style random
// tails, long hex digests, UUIDs and bare numbers. Conservative on purpose: a
// versioned name such as config-2024.yaml or v2 stays exact.
func tempName(base string) bool {
	switch {
	case base == "" || base == "." || base == "..":
		return false
	case strings.HasPrefix(base, ".#"), strings.HasSuffix(base, "~"),
		strings.HasSuffix(base, ".swp"), strings.HasSuffix(base, ".swx"),
		strings.HasSuffix(base, ".tmp"), strings.HasSuffix(base, ".temp"):
		return true
	case reHexName.MatchString(base), reUUIDName.MatchString(base), reDigits.MatchString(base):
		return true
	case reTmpNum.MatchString(base):
		return true
	}
	if m := reRandTail.FindStringSubmatch(base); m != nil && !strings.Contains(base, ".") {
		tail := m[1]
		return reHasDigit.MatchString(tail) && reHasAlpha.MatchString(tail) && strings.ToLower(tail) != tail
	}
	// pip-req-1832 style: a numeric tail of 4+ digits after a dash or underscore.
	if i := strings.LastIndexAny(base, "-_"); i > 0 && len(base)-i-1 >= 4 && reDigits.MatchString(base[i+1:]) && !strings.Contains(base, ".") {
		return true
	}
	return false
}

// normalizeObject returns the object a record is folded under, and whether it
// was widened to a directory.
//
// The learn loop widens in exactly two places, both where the exact target
// never repeats. A connect to a loopback address is folded under the loopback
// range. And a write to a file INSIDE a
// subdirectory of a volatile root is folded under that subdirectory
// ("/run/systemd/sessions/.#a1b2" -> "/run/systemd/sessions"). A file directly
// in the root keeps its own path - widening it would mean proposing "/tmp"
// itself, which is far broader than the evidence. Nothing else is widened:
// executables, destinations and writes anywhere else are exact.
func normalizeObject(kind string, o observe.Object) (observe.Object, bool) {
	obj, fold := normalizeFold(kind, o)
	return obj, fold != ""
}

// normalizeFold is normalizeObject with the reason for any widening.
func normalizeFold(kind string, o observe.Object) (observe.Object, string) {
	if kind == KindConnect {
		// Loopback is folded per address family, whatever the port. Local
		// services talk to each other on ports that never repeat (a proxy's
		// ephemeral listeners, health checks), and a connection to this
		// machine is not egress off it.
		if ip := net.ParseIP(o.IP); ip != nil && ip.IsLoopback() {
			if ip.To4() != nil {
				return observe.Object{IP: LoopbackV4, Proto: ProtoLoopback}, ""
			}
			return observe.Object{IP: LoopbackV6, Proto: ProtoLoopback}, ""
		}
		return o, ""
	}
	if kind != KindFileWrite || !strings.HasPrefix(o.Path, "/") {
		return o, ""
	}
	// The kernel names an unlinked file "<path> (deleted)": judge the path it had.
	p := filepath.Clean(strings.TrimSuffix(o.Path, " (deleted)"))
	if p != o.Path {
		o.Path = p
	}
	for _, root := range volatileRoots {
		if !strings.HasPrefix(p, root+"/") {
			continue
		}
		dir := filepath.Dir(p)
		if dir == root {
			// Directly in the root: one fact for all of them, held back by
			// classify (widening it to a rule would mean allowing the root).
			return observe.Object{Path: root, NS: o.NS}, FoldTempRoot
		}
		return observe.Object{Path: dir, NS: o.NS}, FoldRuntime
	}
	if tempName(filepath.Base(p)) && foldableTemp(p) {
		// Folding moves the target to its directory, so it is only done when the
		// exact file was not itself protected (a swap file of .bashrc stays
		// exact and is judged as the login file it is).
		return observe.Object{Path: filepath.Dir(p), NS: o.NS}, FoldTempName
	}
	return o, ""
}

// Fact is one distinct behaviour: a subject did a kind of thing to an object.
type Fact struct {
	Key     string         `json:"key"` // subject key | kind | object key
	Subject string         `json:"subject"`
	Stable  bool           `json:"stable"` // the subject is a verified principal or a unit
	Kind    string         `json:"kind"`
	Object  observe.Object `json:"object"` // as last seen
	// Dir is set when Object.Path is a directory that stands for the files
	// written inside it (a volatile runtime directory; see normalizeObject).
	Dir bool `json:"dir,omitempty"`
	// Fold says why the object is wider than what was seen (FoldRuntime,
	// FoldTempRoot, FoldTempName); empty for an exact target.
	Fold string `json:"fold,omitempty"`
	// Count is how many records were folded. The kernel learn plane emits at
	// most one record a minute per object, so for a learned workload this is
	// "minutes it was seen in", not a syscall count.
	Count   uint64            `json:"count"`
	First   time.Time         `json:"first"`
	Last    time.Time         `json:"last"`
	ByDay   map[string]uint64 `json:"by_day"`  // UTC date -> count
	Samples []uint64          `json:"samples"` // seq numbers of records that prove it
	// Peers is the distinct source addresses seen for an inbound fact, up to
	// maxFactPeers; PeersMore says the set is larger than what is kept.
	Peers     []string `json:"peers,omitempty"`
	PeersMore bool     `json:"peers_more,omitempty"`
	// PeersN is the most distinct peers any one record reported. Together with
	// the remembered set it is a lower bound on how many sources there were:
	// it never overstates, so a port is never called public-facing on a guess.
	PeersN int `json:"peers_n,omitempty"`
	// Held is set, and never cleared, the first time ANY record folded into
	// this fact names something that must never be proposed. A fact keyed on a
	// name can be seen with many addresses; judging only the last one would
	// let a name that once pointed at a link-local address be proposed because
	// it later pointed somewhere harmless.
	Held string `json:"held,omitempty"`
}

// Days is the number of distinct calendar days the fact was seen on.
func (f *Fact) Days() int { return len(f.ByDay) }

// Table is the fact table for one node. It is safe for concurrent use.
type Table struct {
	mu       sync.Mutex
	facts    map[string]*Fact
	cap      int
	records  uint64 // records folded into a fact
	gaps     uint64 // records known to be missing (from gap records)
	overflow uint64 // records for keys past the cap
	from, to time.Time
}

// NewTable returns an empty table holding at most cap facts (DefaultCap when
// cap <= 0).
func NewTable(cap int) *Table {
	if cap <= 0 {
		cap = DefaultCap
	}
	return &Table{facts: map[string]*Fact{}, cap: cap}
}

func dayOf(t time.Time) string { return t.UTC().Format("2006-01-02") }

// FactOf returns the fact one record would fold into, built by the same code
// Fold uses, so a single behaviour can be judged on its own. ok is false when
// the record is not something the learn loop folds.
func FactOf(r *observe.Record) (Fact, bool) {
	t := NewTable(1)
	t.Fold(r)
	for _, f := range t.facts {
		return *f, true
	}
	return Fact{}, false
}

// NetFacing reports whether the subject has been seen accepting a connection
// from somewhere other than this machine.
func (t *Table) NetFacing(subject string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, f := range t.facts {
		if f.Subject == subject && f.Kind == KindAccept && f.Object.Src != "" && f.Object.Src != "loopback" {
			return true
		}
	}
	return false
}

// Fold adds one record. Only a record that falls OUTSIDE the policy is a fact:
// its Would is deny or quarantine. A record the policy already covers (Would
// allow, or unset) says nothing the learn loop needs. A gap record adds to the
// gap count so a proposal can state its coverage.
func (t *Table) Fold(r *observe.Record) {
	if r == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if r.Kind == observe.KindGap {
		if r.Gap != nil {
			t.gaps += r.Gap.Count
		}
		return
	}
	if !learnable(r.Kind) || r.Would == "" || r.Would == "allow" {
		return
	}
	// Only what was OBSERVED is evidence for a profile: a learned record, or a
	// watched process's would-deny in observe posture. A real deny or a hold
	// from guard or enforce is the policy working, not a behaviour to allow.
	// An inbound connection is reported by the ADR addon, which decides
	// nothing: its records are "seen".
	if r.Verdict != observe.VerdictLearned && r.Verdict != observe.VerdictObserve &&
		!(r.Kind == KindAccept && r.Verdict == observe.VerdictSeen) {
		return
	}
	kind := r.Kind
	if kind == KindFileDelete {
		kind = KindFileWrite
	}
	obj, fold := normalizeFold(kind, r.Object)
	isDir := fold != ""
	okey := obj.Key()
	if okey == "" {
		return
	}
	if t.from.IsZero() || r.At.Before(t.from) {
		t.from = r.At
	}
	if r.At.After(t.to) {
		t.to = r.At
	}
	key := r.Subject.Key() + "|" + kind + "|" + okey
	f := t.facts[key]
	if f == nil {
		if len(t.facts) >= t.cap {
			t.overflow++
			return
		}
		f = &Fact{
			Key:     key,
			Subject: r.Subject.Key(),
			Stable:  r.Subject.Stable(),
			Kind:    kind,
			Dir:     isDir,
			Fold:    fold,
			First:   r.At,
			ByDay:   map[string]uint64{},
		}
		t.facts[key] = f
	}
	t.records++
	if kind == KindAccept && r.Count > 1 {
		f.Count += r.Count - 1 // an accept record already aggregates r.Count connections
	}
	f.Count++
	f.Object = obj
	if kind == KindAccept {
		f.Object.Peers = nil // the fact keeps its own distinct set, below
		f.Object.PeersN = 0
		if r.Object.PeersN > f.PeersN {
			f.PeersN = r.Object.PeersN
		}
		for _, p := range r.Object.Peers {
			if len(f.Peers) >= maxFactPeers {
				f.PeersMore = true
				break
			}
			seen := false
			for _, q := range f.Peers {
				if q == p {
					seen = true
					break
				}
			}
			if !seen {
				f.Peers = append(f.Peers, p)
			}
		}
	}
	if f.Held == "" && kind == KindConnect {
		f.Held = neverProposeEgress(net.ParseIP(r.Object.IP))
	}
	if r.At.Before(f.First) {
		f.First = r.At
	}
	if r.At.After(f.Last) {
		f.Last = r.At
	}
	f.ByDay[dayOf(r.At)]++
	if kind == KindAccept && r.Count > 1 {
		f.ByDay[dayOf(r.At)] += r.Count - 1 // the day counts connections, as Count does
	}
	if len(f.ByDay) > maxDays {
		trimDays(f.ByDay)
	}
	if r.Seq != 0 && len(f.Samples) < maxSamples {
		f.Samples = append(f.Samples, r.Seq)
	}
}

// trimDays drops the oldest days past the bound.
func trimDays(m map[string]uint64) {
	days := make([]string, 0, len(m))
	for d := range m {
		days = append(days, d)
	}
	sort.Strings(days)
	for _, d := range days[:len(days)-maxDays] {
		delete(m, d)
	}
}

// Stats is the table's coverage summary.
type Stats struct {
	Facts    int       `json:"facts"`
	Records  uint64    `json:"records"`
	Gaps     uint64    `json:"gaps"`
	Overflow uint64    `json:"overflow"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
}

// Stats returns the coverage summary.
func (t *Table) Stats() Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Stats{Facts: len(t.facts), Records: t.records, Gaps: t.gaps, Overflow: t.overflow, From: t.from, To: t.to}
}

// Facts returns a copy of every fact, sorted by key so output is stable.
func (t *Table) Facts() []Fact {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Fact, 0, len(t.facts))
	for _, f := range t.facts {
		c := *f
		c.ByDay = make(map[string]uint64, len(f.ByDay))
		for d, n := range f.ByDay {
			c.ByDay[d] = n
		}
		c.Samples = append([]uint64(nil), f.Samples...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// Reset empties the table. The records stay on disk; this only forgets the
// folded facts (an owner starting a fresh learning window).
func (t *Table) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.facts = map[string]*Fact{}
	t.records, t.gaps, t.overflow = 0, 0, 0
	t.from, t.to = time.Time{}, time.Time{}
}

// tableFile is the on-disk form.
type tableFile struct {
	Version  int       `json:"version"`
	Records  uint64    `json:"records"`
	Gaps     uint64    `json:"gaps"`
	Overflow uint64    `json:"overflow"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Facts    []Fact    `json:"facts"`
}

// Save writes the table atomically (write to a temp file, then rename), so a
// crash mid-save leaves the previous file intact.
func (t *Table) Save(path string) error {
	st := t.Stats()
	tf := tableFile{Version: 1, Records: st.Records, Gaps: st.Gaps, Overflow: st.Overflow, From: st.From, To: st.To, Facts: t.Facts()}
	b, err := json.Marshal(tf)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads a saved table. A missing file is an empty table, not an error.
func Load(path string, cap int) (*Table, error) {
	t := NewTable(cap)
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return t, nil
		}
		return nil, err
	}
	var tf tableFile
	if err := json.Unmarshal(b, &tf); err != nil {
		return nil, err
	}
	for i := range tf.Facts {
		f := tf.Facts[i]
		if f.ByDay == nil {
			f.ByDay = map[string]uint64{}
		}
		if len(t.facts) >= t.cap {
			t.overflow += f.Count
			continue
		}
		t.facts[f.Key] = &f
	}
	t.records, t.gaps, t.from, t.to = tf.Records, tf.Gaps, tf.From, tf.To
	t.overflow += tf.Overflow
	return t, nil
}

// Rebuild folds every record in a record log directory into a fresh table. It
// is how a lost or corrupt fact file is recovered: the records are the source
// of truth and the table is a cache of them.
//
// The chain is verified first. Facts become rules an owner signs, so a log that
// does not verify is not folded: Rebuild returns an empty table and the error.
func Rebuild(recordDir string, cap int) (*Table, error) {
	t := NewTable(cap)
	if _, err := observe.Verify(recordDir); err != nil {
		return t, fmt.Errorf("learn: not rebuilding from a record log that does not verify: %w", err)
	}
	err := observe.Scan(recordDir, func(r *observe.Record) error {
		t.Fold(r)
		return nil
	})
	return t, err
}

// SubjectKind splits a subject key ("unit:x.service") into its kind and name.
func SubjectKind(subject string) (kind, name string) {
	if i := strings.IndexByte(subject, ':'); i > 0 {
		return subject[:i], subject[i+1:]
	}
	return "", subject
}

// foldableTemp reports whether a temp-looking file may be folded into its
// directory: never when the exact file, or the file it is a temp copy of, is
// protected, and never into a home directory itself (that would widen a swap
// file into every file at the top of the home).
func foldableTemp(p string) bool {
	dir := filepath.Dir(p)
	if dir == "/" || dir == "/root" || (strings.HasPrefix(dir, "/home/") && !strings.Contains(dir[len("/home/"):], "/")) {
		return false
	}
	if neverProposeWrite(p, "") != "" {
		return false
	}
	orig := filepath.Join(dir, tempOriginal(filepath.Base(p)))
	return neverProposeWrite(orig, "") == ""
}

// tempOriginal strips the usual temp, swap and staging affixes from a name, to
// find the file it stands for (".bashrc.swp" -> ".bashrc", "keys.tmp.12" -> "keys").
func tempOriginal(base string) string {
	b := strings.TrimPrefix(base, ".#")
	b = strings.TrimSuffix(b, "~")
	for _, suf := range []string{".swp", ".swx"} {
		if strings.HasSuffix(b, suf) {
			b = strings.TrimSuffix(b, suf)
			// vim writes ".name.swp" for "name"; keep a dotfile's own dot.
			if strings.HasPrefix(b, ".") && !loginFiles[b] {
				b = strings.TrimPrefix(b, ".")
			}
		}
	}
	if loc := reTmpNum.FindStringIndex(b); loc != nil {
		b = b[:loc[0]]
	}
	return b
}

// FoldWritePath applies the fact table's write-path folding to one path, for
// callers that fold paths outside a Table (a per-run footprint). It returns the
// path to use and why it was widened ("" for an exact path).
func FoldWritePath(p string) (folded, fold string) {
	obj, f := normalizeFold(KindFileWrite, observe.Object{Path: p})
	return obj.Path, f
}

// PseudoWritePath reports a write target that is never worth a rule: not an
// absolute path (an anon inode, a pipe), or under /proc, /sys or /dev.
func PseudoWritePath(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return true
	}
	p = filepath.Clean(p)
	for _, root := range pseudoFS {
		if under(root, p) {
			return true
		}
	}
	return false
}
