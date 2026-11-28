package observe

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/interposed/engine/enforcer"
)

func rec(kind, unit, path string) *Record {
	return &Record{At: time.Unix(1700000000, 0).UTC(), Source: SourceLearn, Kind: kind,
		Subject: Subject{Unit: unit, Exe: "x", PID: 7}, Object: Object{Path: path}, Verdict: VerdictLearned, Would: "deny"}
}

func TestSubjectKeyNeverUsesABarePid(t *testing.T) {
	s := Subject{Principal: "pid:4312", PID: 4312, Exe: "curl"}
	if k := s.Key(); k != "proc:curl" {
		t.Fatalf("key = %q; a pid does not survive a restart and must never be the key", k)
	}
	if s.Stable() {
		t.Fatal("a process name is not a stable subject")
	}
	if k := (Subject{Principal: "pid:1"}).Key(); k != "unknown" {
		t.Fatalf("key with only a pid = %q, want unknown", k)
	}
}

func TestSubjectKeyPrefersVerifiedPrincipalThenUnit(t *testing.T) {
	if k := (Subject{Principal: "agent:bot", Verified: true, Unit: "u.service"}).Key(); k != "agent:bot" {
		t.Fatalf("verified principal: key = %q", k)
	}
	// An unverified claim is not an identity: fall through to the unit.
	if k := (Subject{Principal: "agent:bot", Verified: false, Unit: "u.service"}).Key(); k != "unit:u.service" {
		t.Fatalf("unverified principal must not be the key: %q", k)
	}
}

func TestFromEventConnectCarriesDestinationAndHost(t *testing.T) {
	ev := &enforcer.Event{Kind: enforcer.KindConnect, PID: 9, UID: 1001, Process: "api", Learned: true,
		Dest: &enforcer.Dest{IP: net.ParseIP("54.187.174.169"), Port: 443}, Host: "api.stripe.com", Target: "54.187.174.169:443"}
	r := FromEvent(ev, Meta{Node: "n1", Unit: "payments.service", Would: "deny", Rule: "egress: default"})
	if r.Source != SourceLearn || r.Verdict != VerdictLearned {
		t.Fatalf("learned event: source=%q verdict=%q", r.Source, r.Verdict)
	}
	if r.Object.Host != "api.stripe.com" || r.Object.IP != "54.187.174.169" || r.Object.Port != 443 || r.Object.Path != "" {
		t.Fatalf("object = %+v", r.Object)
	}
	if r.FactKey() != "unit:payments.service|net.connect|api.stripe.com:443" {
		t.Fatalf("fact key = %q", r.FactKey())
	}
	if r.Subject.UID != 1001 {
		t.Fatalf("uid = %d", r.Subject.UID)
	}
}

func TestFromEventUnclassifiedIsNeverAllow(t *testing.T) {
	// A backend event with no disposition exists only because the backend
	// refused it (or would have). It must never be recorded as an allow.
	r := FromEvent(&enforcer.Event{Kind: enforcer.KindFileWrite, Target: "/x"}, Meta{})
	if r.Verdict != VerdictDeny {
		t.Fatalf("verdict = %q, want deny", r.Verdict)
	}
	r = FromEvent(&enforcer.Event{Kind: enforcer.KindFileWrite, Target: "/x", WouldDeny: true}, Meta{})
	if r.Verdict != VerdictObserve {
		t.Fatalf("would-deny verdict = %q, want observe", r.Verdict)
	}
}

func TestRecordChainVerifiesAndResumesAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWriter(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := w.Append(rec("exec", "a.service", "/bin/a")); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	// A restart must continue the SAME chain, not start a new one at seq 1.
	w, err = OpenWriter(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := rec("exec", "a.service", "/bin/b")
	if err := w.Append(r); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if r.Seq != 6 || r.Prev == "" {
		t.Fatalf("after restart: seq=%d prev=%q, want seq 6 linked to seq 5", r.Seq, r.Prev)
	}
	n, err := Verify(dir)
	if err != nil || n != 6 {
		t.Fatalf("verify: n=%d err=%v", n, err)
	}
}

func TestRecordChainDetectsRemovedLine(t *testing.T) {
	dir := t.TempDir()
	w, _ := OpenWriter(dir, Options{})
	for i := 0; i < 6; i++ {
		_ = w.Append(rec("exec", "a.service", "/bin/a"))
	}
	w.Close()
	p := filepath.Join(dir, currentName)
	b, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	cut := append(append([]string{}, lines[:2]...), lines[3:]...) // drop the third record
	_ = os.WriteFile(p, []byte(strings.Join(cut, "\n")+"\n"), 0o600)
	if _, err := Verify(dir); err == nil {
		t.Fatal("a removed record must break verification")
	}
}

func TestRecordChainDetectsAlteredLine(t *testing.T) {
	dir := t.TempDir()
	w, _ := OpenWriter(dir, Options{})
	for i := 0; i < 4; i++ {
		_ = w.Append(rec("exec", "a.service", "/bin/a"))
	}
	w.Close()
	p := filepath.Join(dir, currentName)
	b, _ := os.ReadFile(p)
	// Rewrite what the second record says happened, keeping its seq and prev.
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	lines[1] = strings.Replace(lines[1], `"would":"deny"`, `"would":"allow"`, 1)
	_ = os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	if _, err := Verify(dir); err == nil {
		t.Fatal("an edited record must break verification of the record after it")
	}
}

func TestRecordChainSurvivesRotation(t *testing.T) {
	dir := t.TempDir()
	// Tiny max so every couple of records rotates.
	w, err := OpenWriter(dir, Options{MaxBytes: 600, Keep: 100})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		if err := w.Append(rec("exec", "a.service", "/bin/a")); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	rot, _ := rotatedFiles(dir)
	if len(rot) < 3 {
		t.Fatalf("expected several rotated files, got %d", len(rot))
	}
	n, err := Verify(dir)
	if err != nil || n != 40 {
		t.Fatalf("chain across rotation: n=%d err=%v", n, err)
	}
	// And a restart after rotation still links to the last rotated line.
	w, _ = OpenWriter(dir, Options{MaxBytes: 600, Keep: 100})
	r := rec("exec", "a.service", "/bin/z")
	_ = w.Append(r)
	w.Close()
	if r.Seq != 41 {
		t.Fatalf("seq after restart = %d, want 41", r.Seq)
	}
	if n, err := Verify(dir); err != nil || n != 41 {
		t.Fatalf("verify after restart: n=%d err=%v", n, err)
	}
}

func TestRetentionKeepsAVerifiableTail(t *testing.T) {
	dir := t.TempDir()
	w, _ := OpenWriter(dir, Options{MaxBytes: 600, Keep: 2})
	for i := 0; i < 60; i++ {
		_ = w.Append(rec("exec", "a.service", "/bin/a"))
	}
	w.Close()
	rot, _ := rotatedFiles(dir)
	if len(rot) > 2 {
		t.Fatalf("retention kept %d rotated files, want at most 2", len(rot))
	}
	n, err := Verify(dir)
	if err != nil {
		t.Fatalf("the remaining tail must still verify: %v", err)
	}
	if n == 0 || n >= 60 {
		t.Fatalf("verified %d records; expected a tail shorter than the 60 written", n)
	}
}

func TestResumeIgnoresATornLastLine(t *testing.T) {
	dir := t.TempDir()
	w, _ := OpenWriter(dir, Options{})
	for i := 0; i < 3; i++ {
		_ = w.Append(rec("exec", "a.service", "/bin/a"))
	}
	w.Close()
	p := filepath.Join(dir, currentName)
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"v":1,"seq":4,"prev":"sha256:dead`) // crash mid-write, no newline
	f.Close()
	w, err := OpenWriter(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if w.Seq() != 3 {
		t.Fatalf("resumed seq = %d, want 3 (the torn line is not a record)", w.Seq())
	}
	w.Close()
}

func mkUnit(t *testing.T, root, slice, name string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, slice, name), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestLearnableUnitsExcludeSessionsLoginDaemonsAndSelf(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "cgroup.controllers"), nil, 0o644)
	mkUnit(t, root, "system.slice", "payments-api.service")
	mkUnit(t, root, "system.slice", "docker-abc.scope")
	mkUnit(t, root, "system.slice", "ssh.service")
	mkUnit(t, root, "system.slice", "interposed.service")
	mkUnit(t, root, "system.slice", "some.mount")
	mkUnit(t, root, "user.slice", "user-0.slice")
	units, v2 := ScanUnits(root)
	if !v2 {
		t.Fatal("cgroup v2 not detected")
	}
	idx, learn := IndexUnits(units, map[string]bool{"interposed.service": true})
	got := map[string]bool{}
	for _, id := range learn {
		got[idx[id]] = true
	}
	for _, want := range []string{"payments-api.service", "docker-abc.scope"} {
		if !got[want] {
			t.Errorf("%s should be learnable", want)
		}
	}
	for _, not := range []string{"ssh.service", "interposed.service", "some.mount", "user-0.slice"} {
		if got[not] {
			t.Errorf("%s must not be learned from", not)
		}
	}
	// Every level-2 cgroup is still NAMED, learnable or not, so a watched
	// agent's event in a login session resolves to something.
	if len(idx) != 6 {
		t.Fatalf("index has %d units, want 6", len(idx))
	}
}

func TestScanUnitsWithoutCgroupV2ReportsIt(t *testing.T) {
	if _, v2 := ScanUnits(t.TempDir()); v2 {
		t.Fatal("a root with no cgroup.controllers is not cgroup v2")
	}
}

func TestVerifyDetectsACutTailAndAnEditedLastLine(t *testing.T) {
	mk := func() string {
		dir := t.TempDir()
		w, _ := OpenWriter(dir, Options{})
		for i := 0; i < 5; i++ {
			_ = w.Append(rec("exec", "a.service", "/bin/a"))
		}
		w.Close()
		return dir
	}
	// Cut the last two records off the end. Every remaining link is intact.
	dir := mk()
	p := filepath.Join(dir, currentName)
	b, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	_ = os.WriteFile(p, []byte(strings.Join(lines[:3], "\n")+"\n"), 0o600)
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "cut off") {
		t.Fatalf("a cut tail must be detected: %v", err)
	}
	// Edit the last line. Nothing follows it to contradict the edit.
	dir = mk()
	p = filepath.Join(dir, currentName)
	b, _ = os.ReadFile(p)
	lines = strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	lines[4] = strings.Replace(lines[4], `"would":"deny"`, `"would":"allow"`, 1)
	_ = os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "altered") {
		t.Fatalf("an edited last line must be detected: %v", err)
	}
}

func TestAPartialLastLineIsRepairedNotGluedOnto(t *testing.T) {
	dir := t.TempDir()
	w, _ := OpenWriter(dir, Options{})
	for i := 0; i < 3; i++ {
		_ = w.Append(rec("exec", "a.service", "/bin/a"))
	}
	w.Close()
	p := filepath.Join(dir, currentName)
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"v":1,"seq":4,"prev":"sha256:dead`) // disk filled mid-write
	f.Close()
	w, err := OpenWriter(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Append(rec("exec", "a.service", "/bin/b")); err != nil {
		t.Fatal(err)
	}
	w.Close()
	// The log must still parse and verify: a benign crash must not look like
	// tampering, or leave the log unreadable for good.
	if n, err := Verify(dir); err != nil || n != 4 {
		t.Fatalf("after repair: n=%d err=%v", n, err)
	}
}

func TestLearnableUnitsExcludeLoginDaemonInstances(t *testing.T) {
	for _, name := range []string{"sshd@12-10.0.0.1:22-10.0.0.9:5122.service", "ssh@0.service", "dropbear@1.service"} {
		if (Unit{Slice: "system.slice", Name: name}).Learnable(nil) {
			t.Errorf("%s is a login session and must not be learned from", name)
		}
	}
}

func TestForeignNamespacePathsHaveTheirOwnKey(t *testing.T) {
	host := Object{Path: "/srv/data"}
	ctr := Object{Path: "/srv/data", NS: NSForeign}
	if host.Key() == ctr.Key() {
		t.Fatal("a container-relative path must never share a fact key with the host path of the same name")
	}
}

func TestLastOriginRecoversTheCursorFromTheChain(t *testing.T) {
	dir := t.TempDir()
	// Small files, so the records spread over several of them.
	w, err := OpenWriter(dir, Options{MaxBytes: 600, Keep: 8})
	if err != nil {
		t.Fatal(err)
	}
	put := func(origin string) {
		r := &Record{At: time.Now(), Source: SourceADR, Kind: KindAccept, Verdict: VerdictSeen, Origin: origin}
		if err := w.Append(r); err != nil {
			t.Fatal(err)
		}
	}
	if _, found, err := LastOrigin(dir, "adr:aaa#", 0); err != nil || found {
		t.Fatalf("an empty log has no origin: found=%v err=%v", found, err)
	}
	for i := 1; i <= 12; i++ {
		put("adr:aaa#" + strconv.Itoa(i))
		put("") // the daemon's own records carry no origin
	}
	put("adr:bbb#900") // another instance, later in the log
	put("adr:aaa1#77") // an instance whose id merely starts the same
	_ = w.Close()

	seq, found, err := LastOrigin(dir, "adr:aaa#", 0)
	if err != nil || !found || seq != 12 {
		t.Fatalf("LastOrigin(aaa) = %d found=%v err=%v, want 12", seq, found, err)
	}
	if seq, found, _ := LastOrigin(dir, "adr:bbb#", 0); !found || seq != 900 {
		t.Fatalf("LastOrigin(bbb) = %d found=%v, want 900", seq, found)
	}
	if _, found, _ := LastOrigin(dir, "adr:zzz#", 0); found {
		t.Fatal("an instance that never streamed has no origin")
	}
	// Bounded to the newest file: instance aaa's last records are further
	// back than that, so they are not found and nothing older is read.
	if _, found, _ := LastOrigin(dir, "adr:aaa#", 1); found {
		t.Fatal("a bounded search must not reach past the files it was allowed")
	}
	if seq, found, _ := LastOrigin(dir, "adr:aaa1#", 1); !found || seq != 77 {
		t.Fatalf("the newest file holds aaa1#77: got %d found=%v", seq, found)
	}
}

func TestLoginSlicesAreLearnedOnlyWhenSessionsAreAskedFor(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "cgroup.controllers"), nil, 0o644)
	mkUnit(t, root, "system.slice", "app.service")
	mkUnit(t, root, "system.slice", "ssh.service")
	mkUnit(t, root, "user.slice", "user-0.slice")
	mkUnit(t, root, "user.slice", "user-1000.slice")
	mkUnit(t, root, "user.slice", "user-runtime-dir@0.service")
	mkUnit(t, root, "system.slice", "user-9.slice") // the name alone is not enough
	units, _ := ScanUnits(root)
	names := func(idx UnitIndex, ids []uint64) map[string]bool {
		m := map[string]bool{}
		for _, id := range ids {
			m[idx[id]] = true
		}
		return m
	}
	idx, ids := IndexUnits(units, nil)
	if got := names(idx, ids); len(got) != 1 || !got["app.service"] {
		t.Fatalf("default index must leave sessions out: %v", got)
	}
	idx, ids = IndexUnitsWithSessions(units, map[string]bool{"user-1000.slice": true})
	got := names(idx, ids)
	if len(got) != 2 || !got["app.service"] || !got["user-0.slice"] {
		t.Fatalf("want app.service and user-0.slice (user-1000 excluded, ssh.service never): %v", got)
	}
	for _, n := range []string{"user-.slice", "user-x.slice", "user-0.scope", "system.slice"} {
		if IsSessionUnit(n) {
			t.Fatalf("%q is not a login slice", n)
		}
	}
}
