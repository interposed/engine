package learn

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/interposed/engine/observe"
	"github.com/interposed/engine/policy"
)

const basePolicy = `version: 1
name: test
posture: observe
defaults: {exec: quarantine, file_write: deny, egress: deny}
egress:
  - {action: allow, host: "api.allowed.com", port: 443}
  - {action: deny, host: "blocked.example.com"}
exec:
  - {action: allow, path: /usr/bin/git}
file:
  - {action: allow, path: /var/lib/app}
`

func mustPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(basePolicy))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var day0 = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

func connect(unit, host, ip string, port int, at time.Time) *observe.Record {
	return &observe.Record{Seq: 1, At: at, Kind: KindConnect, Would: "deny", Verdict: observe.VerdictLearned,
		Subject: observe.Subject{Unit: unit, Exe: "api"}, Object: observe.Object{Host: host, IP: ip, Port: port}}
}
func execRec(unit, path string, ino uint64, at time.Time) *observe.Record {
	r := &observe.Record{Seq: 2, At: at, Kind: KindExec, Would: "quarantine", Verdict: observe.VerdictLearned,
		Subject: observe.Subject{Unit: unit, Exe: "api"}, Object: observe.Object{Path: path}}
	if ino != 0 {
		r.Object.ID = &observe.ID{Dev: 1, Ino: ino}
	}
	return r
}
func write(unit, path string, at time.Time) *observe.Record {
	return &observe.Record{Seq: 3, At: at, Kind: KindFileWrite, Would: "deny", Verdict: observe.VerdictLearned,
		Subject: observe.Subject{Unit: unit, Exe: "api"}, Object: observe.Object{Path: path, ID: &observe.ID{Dev: 1, Ino: 5}}}
}

func synth(t *testing.T, tb *Table, w Window) *Proposal {
	t.Helper()
	return Synthesize(tb.Facts(), mustPolicy(t), w, tb.Stats(), Options{StateDir: "/var/lib/interposed"})
}

func findRule(p *Proposal, obj string) *ProposedRule {
	for i := range p.Rules {
		if p.Rules[i].Object() == obj {
			return &p.Rules[i]
		}
	}
	return nil
}
func heldReason(p *Proposal, obj string) string {
	for _, h := range p.HeldBack {
		if h.Object == obj {
			return h.Reason
		}
	}
	return ""
}

func TestFoldIgnoresWhatThePolicyAlreadyCovers(t *testing.T) {
	tb := NewTable(0)
	r := connect("a.service", "api.allowed.com", "1.2.3.4", 443, day0)
	r.Would = "allow"
	tb.Fold(r)
	r2 := connect("a.service", "x.com", "1.2.3.5", 443, day0)
	r2.Would = ""
	tb.Fold(r2)
	if n := tb.Stats().Facts; n != 0 {
		t.Fatalf("facts = %d; a record with would=allow or unset is not a fact", n)
	}
}

func TestFoldAggregatesByFactKeyAndDay(t *testing.T) {
	tb := NewTable(0)
	for i := 0; i < 5; i++ {
		tb.Fold(connect("a.service", "api.stripe.com", "9.9.9.9", 443, day0.Add(time.Duration(i)*time.Minute)))
	}
	tb.Fold(connect("a.service", "api.stripe.com", "9.9.9.10", 443, day0.Add(26*time.Hour)))
	fs := tb.Facts()
	if len(fs) != 1 {
		t.Fatalf("facts = %d, want 1 (same subject, kind and host:port, even with a different address)", len(fs))
	}
	if fs[0].Count != 6 || fs[0].Days() != 2 {
		t.Fatalf("count=%d days=%d, want 6 and 2", fs[0].Count, fs[0].Days())
	}
}

func TestSynthesizeProposesEveryUncoveredBehaviourWithItsEvidence(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("pay.service", "api.stripe.com", "9.9.9.9", 443, day0))
	tb.Fold(connect("pay.service", "", "10.0.0.5", 5432, day0))
	tb.Fold(execRec("pay.service", "/opt/pay/worker", 77, day0))
	tb.Fold(write("pay.service", "/var/log/pay/app.log", day0))
	p := synth(t, tb, Window{})

	// No thresholds: a behaviour seen once is proposed like any other.
	if r := findRule(p, "api.stripe.com:443"); r == nil || r.Egress.Host != "api.stripe.com" || r.Egress.CIDR != "" {
		t.Fatalf("host rule missing or wrong: %+v", r)
	}
	if r := findRule(p, "10.0.0.5:5432"); r == nil || r.Egress.Host != "10.0.0.5" || r.Egress.CIDR != "" || r.Note == "" {
		t.Fatalf("an address with no name must become an exact host:<ip> rule that says so: %+v", r)
	}
	if r := findRule(p, "/opt/pay/worker"); r == nil || r.Exec == nil {
		t.Fatal("exec rule missing")
	}
	r := findRule(p, "/var/log/pay/app.log")
	if r == nil || r.File == nil {
		t.Fatal("file rule missing")
	}
	if len(r.Evidence) != 1 || r.Evidence[0].Subject != "unit:pay.service" || r.Evidence[0].Count != 1 || len(r.Evidence[0].Samples) != 1 {
		t.Fatalf("evidence = %+v", r.Evidence)
	}
	for _, r := range p.Rules {
		if r.ID == "" || !strings.HasPrefix(r.ID, "r-") {
			t.Fatalf("rule without a stable id: %+v", r)
		}
	}
}

func TestSynthesizeSkipsWhatThePolicyNowCovers(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "api.allowed.com", "1.1.1.1", 443, day0))
	tb.Fold(execRec("a.service", "/usr/bin/git", 9, day0))
	tb.Fold(write("a.service", "/var/lib/app/data.db", day0))
	p := synth(t, tb, Window{})
	if len(p.Rules) != 0 || len(p.HeldBack) != 0 {
		t.Fatalf("covered facts must produce nothing: rules=%d held=%d", len(p.Rules), len(p.HeldBack))
	}
}

func TestSynthesizeNeverProposesHeldBackTargets(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "", "169.254.169.254", 80, day0))     // cloud metadata
	tb.Fold(connect("a.service", "", "fe80::1", 80, day0))             // v6 link-local
	tb.Fold(connect("a.service", "", "64:ff9b::a9fe:a9fe", 80, day0))  // NAT64 of 169.254.169.254
	tb.Fold(execRec("a.service", "/memfd:payload (deleted)", 0, day0)) // no stable identity
	tb.Fold(write("a.service", "/etc/cron.d/evil", day0))
	tb.Fold(write("a.service", "/usr/local/bin/tool", day0))
	tb.Fold(write("a.service", "/var/lib/interposed/policy.yaml", day0))
	tb.Fold(write("a.service", "/root/.ssh/authorized_keys", day0))
	// Seen a thousand times: volume must not buy a proposal.
	for i := 0; i < 1000; i++ {
		tb.Fold(connect("a.service", "", "169.254.169.254", 80, day0.Add(time.Duration(i)*time.Minute)))
	}
	p := synth(t, tb, Window{})
	if len(p.Rules) != 0 {
		t.Fatalf("held-back targets were proposed: %+v", p.Rules)
	}
	for _, obj := range []string{"169.254.169.254:80", "fe80::1:80", "64:ff9b::a9fe:a9fe:80", "/memfd:payload (deleted)",
		"/etc/cron.d/evil", "/usr/local/bin/tool", "/var/lib/interposed/policy.yaml", "/root/.ssh/authorized_keys"} {
		if heldReason(p, obj) == "" {
			t.Errorf("%s should be listed as held back", obj)
		}
	}
}

func TestSynthesizeHoldsBackWhatThePolicyExplicitlyDenies(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "blocked.example.com", "5.5.5.5", 443, day0))
	p := synth(t, tb, Window{})
	if len(p.Rules) != 0 {
		t.Fatal("an allow must never be proposed for something a deny rule covers")
	}
	if !strings.Contains(heldReason(p, "blocked.example.com:443"), "explicitly refuses") {
		t.Fatalf("held back = %+v", p.HeldBack)
	}
}

func TestSynthesizeIgnoresPseudoFilesystemWrites(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(write("a.service", "/dev/null", day0))
	tb.Fold(write("a.service", "/proc/self/oom_score_adj", day0))
	tb.Fold(write("a.service", "/sys/fs/cgroup/x/cgroup.procs", day0))
	p := synth(t, tb, Window{})
	if len(p.Rules) != 0 || len(p.HeldBack) != 0 || p.Ignored != 3 {
		t.Fatalf("rules=%d held=%d ignored=%d, want 0/0/3", len(p.Rules), len(p.HeldBack), p.Ignored)
	}
}

func TestSynthesizeGroupsSubjectsUnderOneRule(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "db.internal", "10.0.0.9", 5432, day0))
	tb.Fold(connect("b.service", "db.internal", "10.0.0.9", 5432, day0))
	p := synth(t, tb, Window{})
	if len(p.Rules) != 1 || len(p.Rules[0].Evidence) != 2 {
		t.Fatalf("want one rule with two subjects as evidence, got %+v", p.Rules)
	}
}

func TestSynthesizeMarksAProcessNameSubjectAsNotStable(t *testing.T) {
	tb := NewTable(0)
	r := connect("", "x.com", "7.7.7.7", 443, day0) // no unit, no principal
	tb.Fold(r)
	p := synth(t, tb, Window{})
	if len(p.Rules) != 1 || p.Rules[0].Evidence[0].Stable || p.Rules[0].Evidence[0].Subject != "proc:api" {
		t.Fatalf("evidence = %+v", p.Rules)
	}
}

func TestSynthesizeWindowSelectsDays(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "old.com", "1.1.1.1", 443, day0))
	tb.Fold(connect("a.service", "new.com", "1.1.1.2", 443, day0.Add(72*time.Hour)))
	p := synth(t, tb, Window{From: day0.Add(48 * time.Hour)})
	if findRule(p, "new.com:443") == nil || findRule(p, "old.com:443") != nil {
		t.Fatalf("window should keep only new.com: %+v", p.Rules)
	}
	if p.Window.Facts != 1 {
		t.Fatalf("facts in window = %d", p.Window.Facts)
	}
}

func TestFactTablePastCapReportsOverflow(t *testing.T) {
	tb := NewTable(3)
	for i := 0; i < 5; i++ {
		tb.Fold(write("a.service", filepath.Join("/data", string(rune('a'+i))), day0))
	}
	st := tb.Stats()
	if st.Facts != 3 || st.Overflow != 2 {
		t.Fatalf("facts=%d overflow=%d, want 3 and 2 (one past the cap is counted, not stored)", st.Facts, st.Overflow)
	}
	// An existing key still folds at the cap.
	tb.Fold(write("a.service", "/data/a", day0))
	if tb.Stats().Overflow != 2 || tb.Facts()[0].Count != 2 {
		t.Fatal("a known key must keep counting when the table is full")
	}
	if p := synth(t, tb, Window{}); p.Window.Overflow != 2 {
		t.Fatalf("the proposal must state the overflow: %+v", p.Window)
	}
}

func TestGapRecordsAreCountedIntoTheProposal(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(&observe.Record{Kind: observe.KindGap, At: day0, Gap: &observe.Gap{Reason: "ringbuf", Count: 40}})
	tb.Fold(connect("a.service", "x.com", "1.1.1.1", 443, day0))
	if p := synth(t, tb, Window{}); p.Window.Gaps != 40 {
		t.Fatalf("gaps = %d, want 40", p.Window.Gaps)
	}
}

func TestFactTableSaveLoadRoundTrips(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "x.com", "1.1.1.1", 443, day0))
	tb.Fold(connect("a.service", "x.com", "1.1.1.1", 443, day0.Add(25*time.Hour)))
	path := filepath.Join(t.TempDir(), "learn", "facts.json")
	if err := tb.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, b := tb.Facts(), got.Facts()
	if len(b) != 1 || b[0].Count != a[0].Count || b[0].Days() != 2 || got.Stats().Records != 2 {
		t.Fatalf("round trip lost data: %+v", b)
	}
	if empty, err := Load(filepath.Join(t.TempDir(), "absent.json"), 0); err != nil || empty.Stats().Facts != 0 {
		t.Fatalf("a missing file is an empty table: %v", err)
	}
}

func TestFactTableRebuildsFromRecords(t *testing.T) {
	dir := t.TempDir()
	w, err := observe.OpenWriter(dir, observe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	live := NewTable(0)
	for _, r := range []*observe.Record{
		connect("a.service", "x.com", "1.1.1.1", 443, day0),
		connect("a.service", "x.com", "1.1.1.1", 443, day0.Add(time.Hour)),
		write("a.service", "/data/f", day0),
	} {
		if err := w.Append(r); err != nil {
			t.Fatal(err)
		}
		live.Fold(r)
	}
	w.Close()
	rebuilt, err := Rebuild(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, b := live.Facts(), rebuilt.Facts()
	if len(a) != len(b) || a[0].Count != b[0].Count || a[1].Key != b[1].Key {
		t.Fatalf("rebuilt table differs: live=%+v rebuilt=%+v", a, b)
	}
}

func proposalFor(t *testing.T, tb *Table) *Proposal {
	t.Helper()
	p := synth(t, tb, Window{})
	p.ID = "prop-1"
	p.BasePolicySHA256 = PolicySHA256([]byte(basePolicy))
	return p
}

func TestMergeAddsOnlySelectedRulesAndKeepsPosture(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "api.stripe.com", "9.9.9.9", 443, day0))
	tb.Fold(connect("a.service", "other.com", "9.9.9.8", 443, day0))
	p := proposalFor(t, tb)
	want := findRule(p, "api.stripe.com:443").ID
	out, added, err := Merge([]byte(basePolicy), p, []string{want, want}, Options{})
	if err != nil || added != 1 {
		t.Fatalf("merge: added=%d err=%v", added, err)
	}
	pol, err := policy.Parse(out)
	if err != nil {
		t.Fatalf("merged policy must parse under the strict loader: %v", err)
	}
	if pol.Posture != policy.Observe {
		t.Fatalf("posture changed to %q; applying a proposal must never change posture", pol.Posture)
	}
	if a, _ := pol.DecideEgress(nil, 443, "api.stripe.com"); a != policy.Allow {
		t.Fatal("selected rule not in the merged policy")
	}
	if a, _ := pol.DecideEgress(nil, 443, "other.com"); a == policy.Allow {
		t.Fatal("an unselected rule was merged")
	}
	// The pre-existing rules, including the deny, are intact.
	if a, _ := pol.DecideEgress(nil, 443, "blocked.example.com"); a != policy.Deny {
		t.Fatal("an existing deny rule was lost in the merge")
	}
}

func TestProposalRefusesStaleBasePolicy(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "api.stripe.com", "9.9.9.9", 443, day0))
	p := proposalFor(t, tb)
	changed := basePolicy + "  - {action: deny, path: /tmp/x}\n"
	if _, _, err := Merge([]byte(changed), p, []string{p.Rules[0].ID}, Options{}); !errors.Is(err, ErrStale) {
		t.Fatalf("merge against a changed policy: err=%v, want ErrStale", err)
	}
}

func TestMergeRefusesAnIdThatIsNotAProposedRule(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "", "169.254.169.254", 80, day0))
	p := proposalFor(t, tb)
	// A held-back item has no rule id, so no id can select it.
	if _, _, err := Merge([]byte(basePolicy), p, []string{"r-doesnotexist"}, Options{}); err == nil {
		t.Fatal("an unknown rule id must be an error, not a silent skip")
	}
}

func TestMergeRefusesATamperedProposalRule(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "api.stripe.com", "9.9.9.9", 443, day0))
	p := proposalFor(t, tb)
	// A proposal round-trips through a client. If it comes back with a rule
	// turned into something other than a plain allow, it is refused.
	p.Rules[0].Egress.Action = policy.Deny
	if _, _, err := Merge([]byte(basePolicy), p, []string{p.Rules[0].ID}, Options{}); err == nil {
		t.Fatal("a non-allow rule in a proposal must be refused")
	}
	p.Rules[0].Egress.Action = policy.Allow
	for name, mut := range map[string]func(*policy.EgressRule){
		"a cidr":      func(e *policy.EgressRule) { e.CIDR = "0.0.0.0/0" },
		"a wildcard":  func(e *policy.EgressRule) { e.Host = "*.stripe.com" },
		"any port":    func(e *policy.EgressRule) { e.Port = 0 },
		"a cidr only": func(e *policy.EgressRule) { e.Host, e.CIDR = "", "0.0.0.0/0" },
	} {
		orig := *p.Rules[0].Egress
		mut(p.Rules[0].Egress)
		if _, _, err := Merge([]byte(basePolicy), p, []string{p.Rules[0].ID}, Options{}); err == nil {
			t.Errorf("a rule widened to %s must be refused", name)
		}
		*p.Rules[0].Egress = orig
	}
}

func TestReadinessCountsWhatEnforceWouldBlock(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "api.stripe.com", "9.9.9.9", 443, day0))
	tb.Fold(connect("a.service", "", "169.254.169.254", 80, day0)) // held back: still blocked by enforce
	tb.Fold(write("a.service", "/dev/null", day0))                 // ignored
	tb.Fold(connect("a.service", "api.allowed.com", "1.1.1.1", 443, day0))
	pol := mustPolicy(t)
	o := Options{}
	if n := Readiness(tb.Facts(), pol, Window{}, o); n != 2 {
		t.Fatalf("readiness = %d, want 2", n)
	}
	// After the proposed rule is applied, only the held-back one remains.
	p := proposalFor(t, tb)
	out, _, err := Merge([]byte(basePolicy), p, []string{findRule(p, "api.stripe.com:443").ID}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	pol2, _ := policy.Parse(out)
	if n := Readiness(tb.Facts(), pol2, Window{}, o); n != 1 {
		t.Fatalf("readiness after apply = %d, want 1", n)
	}
	// A window with no activity is ready.
	if n := Readiness(tb.Facts(), pol2, Window{From: day0.Add(72 * time.Hour)}, o); n != 0 {
		t.Fatalf("readiness over a quiet window = %d, want 0", n)
	}
}

func TestRuntimeDirectoryWritesFoldIntoOneDirectoryFact(t *testing.T) {
	tb := NewTable(0)
	// systemd-style staging files: a new random name on every write.
	for _, n := range []string{".#13243422612eb960557428", ".#132435810ab494a82c8b76", "132435.ref"} {
		tb.Fold(write("logind.service", "/run/systemd/sessions/"+n, day0))
	}
	fs := tb.Facts()
	if len(fs) != 1 || !fs[0].Dir || fs[0].Object.Path != "/run/systemd/sessions" || fs[0].Count != 3 {
		t.Fatalf("want one directory fact with count 3, got %+v", fs)
	}
	p := synth(t, tb, Window{})
	r := findRule(p, "/run/systemd/sessions")
	if r == nil || r.File == nil || r.Note == "" {
		t.Fatalf("want one directory rule that says it is a directory: %+v", p.Rules)
	}
}

func TestOnlyRuntimeSubdirectoriesAreWidened(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(write("a.service", "/tmp/scratch.dat", day0))          // directly in the root: exact
	tb.Fold(write("a.service", "/var/lib/app2/cache/x.bin", day0)) // not volatile: exact
	tb.Fold(write("a.service", "/var/log/app/app.log", day0))      // not volatile: exact
	tb.Fold(write("a.service", "/var/tmp/build-88/out.o", day0))   // volatile subdirectory: widened
	tb.Fold(write("a.service", "/run/../etc/passwd", day0))        // must not be treated as under /run
	p := synth(t, tb, Window{})
	for _, exact := range []string{"/tmp/scratch.dat", "/var/lib/app2/cache/x.bin", "/var/log/app/app.log"} {
		if r := findRule(p, exact); r == nil || r.Note != "" {
			t.Errorf("%s must stay an exact file rule", exact)
		}
	}
	if findRule(p, "/tmp") != nil {
		t.Error("a write directly in /tmp must never widen to /tmp itself")
	}
	if findRule(p, "/var/tmp/build-88") == nil {
		t.Error("a write inside a /var/tmp subdirectory should fold under that subdirectory")
	}
	if heldReason(p, "/etc/passwd") == "" {
		t.Errorf("a traversal out of /run must be judged as the path it resolves to: rules=%+v held=%+v", p.Rules, p.HeldBack)
	}
}

// TestEveryProposedRuleSurvivesTheStrictPolicyValidator merges ALL rules of a
// proposal covering each rule shape the synthesizer can produce, and applies
// the strict loader to the result. A rule the validator rejects would make the
// whole proposal un-appliable (found live: an address rule written as
// cidr+port, which the policy model refuses).
func TestEveryProposedRuleSurvivesTheStrictPolicyValidator(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "api.stripe.com", "9.9.9.9", 443, day0)) // name
	tb.Fold(connect("a.service", "", "8.8.8.8", 53, day0))                // v4 address
	tb.Fold(connect("a.service", "", "2001:db8::1", 443, day0))           // v6 address
	tb.Fold(execRec("a.service", "/opt/app/worker", 5, day0))
	tb.Fold(write("a.service", "/var/log/app/app.log", day0))
	tb.Fold(write("a.service", "/run/app/sock.tmp", day0)) // directory rule
	p := proposalFor(t, tb)
	if len(p.Rules) != 6 {
		t.Fatalf("rules = %d, want 6: %+v", len(p.Rules), p.Rules)
	}
	var ids []string
	for _, r := range p.Rules {
		ids = append(ids, r.ID)
	}
	out, added, err := Merge([]byte(basePolicy), p, ids, Options{})
	if err != nil {
		t.Fatalf("merging every proposed rule: %v", err)
	}
	if added != 6 {
		t.Fatalf("added = %d, want 6", added)
	}
	pol, err := policy.Parse(out)
	if err != nil {
		t.Fatalf("merged policy fails the strict loader: %v", err)
	}
	// And once applied, nothing in the table is left uncovered.
	if n := Readiness(tb.Facts(), pol, Window{}, Options{}); n != 0 {
		t.Fatalf("readiness after applying every rule = %d, want 0", n)
	}
	// An address rule must cover that address on that port and nothing wider.
	if a, _ := DecideEgress(pol, net.ParseIP("8.8.8.8"), 53, ""); a != policy.Allow {
		t.Fatal("8.8.8.8:53 not allowed after apply")
	}
	if a, _ := DecideEgress(pol, net.ParseIP("8.8.8.8"), 443, ""); a == policy.Allow {
		t.Fatal("the address rule leaked to another port")
	}
	if a, _ := DecideEgress(pol, net.ParseIP("8.8.4.4"), 53, ""); a == policy.Allow {
		t.Fatal("the address rule leaked to another address")
	}
}

func TestDecideEgressAddressRuleNeverOverridesAWrittenRefusal(t *testing.T) {
	pol, err := policy.Parse([]byte(`version: 1
name: t
posture: observe
defaults: {exec: quarantine, file_write: deny, egress: deny}
egress:
  - {action: deny, host: "bad.example.com"}
  - {action: allow, host: "5.5.5.5", port: 443}
  - {action: deny, host: "6.6.6.6"}
`))
	if err != nil {
		t.Fatal(err)
	}
	// The name is explicitly denied; an allow that pins its address must not
	// open it.
	if a, _ := DecideEgress(pol, net.ParseIP("5.5.5.5"), 443, "bad.example.com"); a != policy.Deny {
		t.Fatalf("explicit deny of the name was overridden by an address allow: %v", a)
	}
	// With a harmless name, the address rule applies.
	if a, _ := DecideEgress(pol, net.ParseIP("5.5.5.5"), 443, "cdn.example.com"); a != policy.Allow {
		t.Fatalf("address allow should cover a destination whose name has no rule: %v", a)
	}
	// An explicit refusal of the address is reported as such, not as the default.
	if a, why := DecideEgress(pol, net.ParseIP("6.6.6.6"), 443, "x.example.com"); a != policy.Deny || strings.HasSuffix(why, "default") {
		t.Fatalf("explicit deny of the address: act=%v why=%q", a, why)
	}
}

func TestLoopbackConnectsFoldIntoOneRulePerFamily(t *testing.T) {
	tb := NewTable(0)
	for _, port := range []int{34778, 37588, 39912, 65535} {
		tb.Fold(connect("proxy.service", "", "127.0.0.1", port, day0))
	}
	tb.Fold(connect("proxy.service", "", "127.0.0.53", 53, day0))
	tb.Fold(connect("proxy.service", "", "::1", 4001, day0))
	tb.Fold(connect("proxy.service", "", "10.0.0.1", 8080, day0)) // not loopback: exact
	if n := tb.Stats().Facts; n != 3 {
		t.Fatalf("facts = %d, want 3 (v4 loopback, v6 loopback, one private address)", n)
	}
	p := proposalFor(t, tb)
	v4 := findRule(p, "127.0.0.0/8")
	if v4 == nil || v4.Egress.CIDR != LoopbackV4 || v4.Egress.Port != 0 || v4.Note == "" || v4.Evidence[0].Count != 5 {
		t.Fatalf("v4 loopback rule = %+v", v4)
	}
	if findRule(p, "::1/128") == nil || findRule(p, "10.0.0.1:8080") == nil {
		t.Fatalf("rules = %+v", p.Rules)
	}
	var ids []string
	for _, r := range p.Rules {
		ids = append(ids, r.ID)
	}
	out, added, err := Merge([]byte(basePolicy), p, ids, Options{})
	if err != nil || added != 3 {
		t.Fatalf("merge: added=%d err=%v", added, err)
	}
	pol, err := policy.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if n := Readiness(tb.Facts(), pol, Window{}, Options{}); n != 0 {
		t.Fatalf("readiness after apply = %d, want 0", n)
	}
	// The loopback rule must not reach off the machine.
	if a, _ := pol.DecideEgress(net.ParseIP("128.0.0.1"), 80, ""); a == policy.Allow {
		t.Fatal("the loopback rule covers a non-loopback address")
	}
}

func TestMergeRefusesACidrThatIsNotLoopback(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "", "127.0.0.1", 9000, day0))
	p := proposalFor(t, tb)
	p.Rules[0].Egress.CIDR = "0.0.0.0/0"
	if _, _, err := Merge([]byte(basePolicy), p, []string{p.Rules[0].ID}, Options{}); err == nil {
		t.Fatal("a loopback rule rewritten to 0.0.0.0/0 must be refused")
	}
	p.Rules[0].Egress.CIDR = "127.0.0.0/7" // one bit wider reaches 126.0.0.0/8
	if _, _, err := Merge([]byte(basePolicy), p, []string{p.Rules[0].ID}, Options{}); err == nil {
		t.Fatal("a widened loopback range must be refused")
	}
}

// ---- findings from the adversarial review, each pinned -----------------------

func TestANameOnceSeenAtALinkLocalAddressStaysHeldBack(t *testing.T) {
	tb := NewTable(0)
	// The same name, first resolving to the metadata address, then to
	// something harmless. Judging only the last address would propose it.
	tb.Fold(connect("a.service", "sneaky.example.com", "169.254.169.254", 80, day0))
	tb.Fold(connect("a.service", "sneaky.example.com", "93.184.216.34", 80, day0.Add(time.Minute)))
	p := synth(t, tb, Window{})
	if len(p.Rules) != 0 {
		t.Fatalf("a name that pointed at a link-local address was proposed: %+v", p.Rules)
	}
	if !strings.Contains(heldReason(p, "sneaky.example.com:80"), "link-local") {
		t.Fatalf("held back = %+v", p.HeldBack)
	}
	// And the hold survives a save and load.
	path := filepath.Join(t.TempDir(), "facts.json")
	if err := tb.Save(path); err != nil {
		t.Fatal(err)
	}
	tb2, _ := Load(path, 0)
	if p2 := synth(t, tb2, Window{}); len(p2.Rules) != 0 {
		t.Fatal("the hold was lost across a save and load")
	}
}

func TestPathsFromAForeignMountNamespaceAreNeverProposed(t *testing.T) {
	tb := NewTable(0)
	// A process in its own mount namespace can make any path string appear.
	w := write("ctr.scope", "/srv/app/data.db", day0)
	w.Object.NS = observe.NSForeign
	tb.Fold(w)
	e := execRec("ctr.scope", "/usr/local/bin/node", 9, day0)
	e.Object.NS = observe.NSForeign
	tb.Fold(e)
	// The same path seen on the host is a separate fact and is proposed.
	tb.Fold(write("host.service", "/srv/app/data.db", day0))
	p := synth(t, tb, Window{})
	if len(p.Rules) != 1 || p.Rules[0].Evidence[0].Subject != "unit:host.service" {
		t.Fatalf("only the host-namespace write may be proposed: %+v", p.Rules)
	}
	if len(p.HeldBack) != 2 {
		t.Fatalf("both foreign-namespace paths must be listed as held back: %+v", p.HeldBack)
	}
	for _, h := range p.HeldBack {
		if !strings.Contains(h.Reason, "mount namespace") {
			t.Fatalf("reason = %q", h.Reason)
		}
	}
}

func TestLoginAndCredentialFilesAreNeverProposedAnywhere(t *testing.T) {
	tb := NewTable(0)
	for _, p := range []string{
		"/home/deploy/.ssh/authorized_keys", "/home/deploy/.bashrc", "/srv/git/.ssh/config",
		"/root/notes.txt", "/var/spool/cron/crontabs/root", "/opt/app/.gnupg/pubring.kbx", "/data/authorized_keys",
	} {
		tb.Fold(write("a.service", p, day0))
	}
	p := synth(t, tb, Window{})
	if len(p.Rules) != 0 {
		t.Fatalf("proposed: %+v", p.Rules)
	}
	if len(p.HeldBack) != 7 {
		t.Fatalf("held back %d of 7: %+v", len(p.HeldBack), p.HeldBack)
	}
}

func TestOnlyObservedRecordsAreEvidence(t *testing.T) {
	tb := NewTable(0)
	// An enforce-posture deny and a hold are the policy working. Folding them
	// would propose allowing exactly what was just refused.
	for _, v := range []string{observe.VerdictDeny, observe.VerdictQuarantine, observe.VerdictAllow, ""} {
		r := connect("a.service", "refused.example.com", "9.9.9.9", 443, day0)
		r.Verdict = v
		tb.Fold(r)
	}
	if n := tb.Stats().Facts; n != 0 {
		t.Fatalf("facts = %d; only learned and observe verdicts are evidence", n)
	}
	r := connect("a.service", "seen.example.com", "9.9.9.9", 443, day0)
	r.Verdict = observe.VerdictObserve
	tb.Fold(r)
	if n := tb.Stats().Facts; n != 1 {
		t.Fatalf("an observe-posture would-deny is evidence: facts = %d", n)
	}
}

func TestRebuildRefusesALogThatDoesNotVerify(t *testing.T) {
	dir := t.TempDir()
	w, _ := observe.OpenWriter(dir, observe.Options{})
	for i := 0; i < 4; i++ {
		_ = w.Append(connect("a.service", "x.com", "1.1.1.1", 443, day0))
	}
	w.Close()
	// Rewrite the last record to name another host: an edit the chain's middle
	// links cannot see.
	p := filepath.Join(dir, "current.jsonl")
	b, _ := os.ReadFile(p)
	b = []byte(strings.Replace(string(b), `"seq":4`, `"seq":4,"tampered":1`, 1))
	_ = os.WriteFile(p, b, 0o600)
	tb, err := Rebuild(dir, 0)
	if err == nil {
		t.Fatal("rebuilding from a tampered log must fail")
	}
	if tb == nil || tb.Stats().Facts != 0 {
		t.Fatal("a log that does not verify must yield no facts")
	}
}

func TestMergeReJudgesAStoredProposalAgainstTheNeverProposeLists(t *testing.T) {
	tb := NewTable(0)
	tb.Fold(connect("a.service", "api.stripe.com", "9.9.9.9", 443, day0))
	tb.Fold(write("a.service", "/var/log/app.log", day0))
	p := proposalFor(t, tb)
	o := Options{StateDir: "/var/lib/interposed"}
	eg, fl := findRule(p, "api.stripe.com:443"), findRule(p, "/var/log/app.log")
	// The stored proposal is edited on disk into shapes the synthesizer would
	// never emit. Each still has the SHAPE of a plain allow.
	eg.Egress.Host = "169.254.169.254"
	if _, _, err := Merge([]byte(basePolicy), p, []string{eg.ID}, o); err == nil {
		t.Error("an allow of the metadata address was merged")
	}
	eg.Egress.Host = "blocked.example.com"
	if _, _, err := Merge([]byte(basePolicy), p, []string{eg.ID}, o); err == nil {
		t.Error("an allow of an explicitly denied host was merged")
	}
	for _, bad := range []string{"/etc/sudoers.d/x", "/var/lib/interposed/policy.yaml", "/home/u/.ssh/authorized_keys"} {
		fl.File.Path = bad
		if _, _, err := Merge([]byte(basePolicy), p, []string{fl.ID}, o); err == nil {
			t.Errorf("a write allow for %s was merged", bad)
		}
	}
}
