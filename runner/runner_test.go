//go:build unix

package runner

import (
	"context"
	"testing"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/seam"
)

// captureSink records the events (with their disposition) it was handed.
type captureSink struct{ evs []*enforcer.Event }

func (s *captureSink) Emit(_ context.Context, ev *enforcer.Event) error {
	s.evs = append(s.evs, ev)
	return nil
}
func (s *captureSink) Close() error { return nil }

func testConfig(t *testing.T, observe bool, deny map[enforcer.FileID]bool) (Config, *enforcer.Noop, *captureSink) {
	t.Helper()
	n := enforcer.NewNoop()
	sink := &captureSink{}
	c := Config{
		Backend: n,
		Observe: observe,
		Deny:    deny,
		Sink:    sink,
		Resolve: func(string) (enforcer.FileID, error) { return enforcer.FileID{}, nil },
	}
	c, err := c.withDefaults()
	if err != nil {
		t.Fatalf("withDefaults: %v", err)
	}
	return c, n, sink
}

func execEvent(dev, ino uint64, target string) *enforcer.Event {
	return &enforcer.Event{Kind: enforcer.KindExec, PID: 1234, Target: target, FileID: enforcer.FileID{Dev: dev, Ino: ino}}
}

func TestClassify(t *testing.T) {
	deny := map[enforcer.FileID]bool{{Dev: 1, Ino: 10}: true}
	cases := []struct {
		name string
		ev   *enforcer.Event
		want outcome
	}{
		{"unknown exec quarantines", execEvent(1, 20, "/usr/bin/curl"), outQuarantine},
		{"denied inode is deny", execEvent(1, 10, "/evil"), outDenied},
		{"inode-less exec is deny", execEvent(0, 0, "(memfd)"), outDenied},
	}
	for _, tc := range cases {
		if got := classify(tc.ev, deny); got != tc.want {
			t.Errorf("%s: classify = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestUnknownExecQuarantines(t *testing.T) {
	c, n, sink := testConfig(t, false, nil)
	id := enforcer.FileID{Dev: 1, Ino: 20}
	c.handle(context.Background(), execEvent(id.Dev, id.Ino, "/usr/bin/curl"))

	if len(sink.evs) != 1 || sink.evs[0].Disposition != enforcer.DispQuarantine {
		t.Fatalf("audit disposition = %q, want quarantine", dispOf(sink))
	}
	if n.Allowed(id) {
		t.Fatal("a quarantined inode must not be allowed by the run (resolution is a separate layer)")
	}
}

func TestDeniedInodeRecordedAsDeny(t *testing.T) {
	id := enforcer.FileID{Dev: 1, Ino: 10}
	c, n, sink := testConfig(t, false, map[enforcer.FileID]bool{id: true})
	c.handle(context.Background(), execEvent(id.Dev, id.Ino, "/evil"))

	if sink.evs[0].Disposition != enforcer.DispDeny {
		t.Fatalf("audit disposition = %q, want deny", sink.evs[0].Disposition)
	}
	if n.Allowed(id) {
		t.Fatal("a policy-denied inode must never become allowed")
	}
}

func TestObserveRecordsAsObserve(t *testing.T) {
	c, _, sink := testConfig(t, true /* observe */, nil)
	id := enforcer.FileID{Dev: 1, Ino: 20}
	c.handle(context.Background(), execEvent(id.Dev, id.Ino, "/usr/bin/curl"))
	if sink.evs[0].Disposition != enforcer.DispObserve {
		t.Fatalf("audit disposition = %q, want observe", sink.evs[0].Disposition)
	}
}

// A non-exec event reaches userspace only because the backend refused it
// (enforce) or would have (observe, WouldDeny). The audit must say so: a
// kernel-denied operation recorded as "allow" was the run-4 audit finding
// core:audit-stream:nonexec-deny-labeled-allow, observed live on 6.12 and 7.0.
func TestNonExecDenyRecordedAsDeny(t *testing.T) {
	c, _, sink := testConfig(t, false, nil)
	c.handle(context.Background(), &enforcer.Event{Kind: enforcer.KindConnect, Target: "1.1.1.1:443"})
	if len(sink.evs) != 1 {
		t.Fatalf("non-exec event not audited (%d sink writes)", len(sink.evs))
	}
	if sink.evs[0].Disposition != enforcer.DispDeny {
		t.Fatalf("enforce-posture non-exec denial recorded as %q, want deny", sink.evs[0].Disposition)
	}
}

func TestNonExecObserveWouldDenyRecordedAsObserve(t *testing.T) {
	c, _, sink := testConfig(t, false, nil)
	c.handle(context.Background(), &enforcer.Event{Kind: enforcer.KindFileDelete, Target: "/tmp/x", WouldDeny: true})
	if sink.evs[0].Disposition != enforcer.DispObserve {
		t.Fatalf("observe would-deny recorded as %q, want observe", sink.evs[0].Disposition)
	}
}

// A backend that already classified its event keeps its label.
func TestNonExecBackendDispositionPreserved(t *testing.T) {
	c, _, sink := testConfig(t, false, nil)
	c.handle(context.Background(), &enforcer.Event{Kind: enforcer.KindFileWrite, Target: "/tmp/y", Disposition: enforcer.DispAllow})
	if sink.evs[0].Disposition != enforcer.DispAllow {
		t.Fatalf("pre-labeled event rewritten to %q, want allow preserved", sink.evs[0].Disposition)
	}
}

// fakeGate is a basic-approval gate with a fixed verdict, for driving the
// runner's quarantine-resolution branch without a terminal.
type fakeGate struct {
	decision enforcer.Decision
	err      error
	calls    int
}

func (g *fakeGate) Decide(context.Context, seam.ApprovalRequest) (enforcer.Decision, error) {
	g.calls++
	return g.decision, g.err
}

func TestApprovedQuarantineAllowsInodeAndRecordsAllow(t *testing.T) {
	c, n, sink := testConfig(t, false, nil)
	g := &fakeGate{decision: enforcer.DecisionAllow}
	c.Gate = g
	id := enforcer.FileID{Dev: 1, Ino: 20}
	c.handle(context.Background(), execEvent(id.Dev, id.Ino, "/usr/bin/curl"))

	if g.calls != 1 {
		t.Fatalf("gate consulted %d times, want 1", g.calls)
	}
	if sink.evs[0].Disposition != enforcer.DispAllow {
		t.Fatalf("disposition = %q, want allow", sink.evs[0].Disposition)
	}
	if !n.Allowed(id) {
		t.Fatal("an approved unknown binary must have its inode allowed (so the retry runs)")
	}
}

func TestRefusedQuarantineRecordsDenyAndAllowsNothing(t *testing.T) {
	c, n, sink := testConfig(t, false, nil)
	c.Gate = &fakeGate{decision: enforcer.DecisionDeny}
	id := enforcer.FileID{Dev: 1, Ino: 21}
	c.handle(context.Background(), execEvent(id.Dev, id.Ino, "/usr/bin/nc"))

	if sink.evs[0].Disposition != enforcer.DispDeny {
		t.Fatalf("disposition = %q, want deny", sink.evs[0].Disposition)
	}
	if n.Allowed(id) {
		t.Fatal("a refused approval must not allow the inode")
	}
}

func TestGateErrorIsFailClosed(t *testing.T) {
	c, n, sink := testConfig(t, false, nil)
	c.Gate = &fakeGate{decision: enforcer.DecisionAllow, err: context.DeadlineExceeded}
	id := enforcer.FileID{Dev: 1, Ino: 22}
	c.handle(context.Background(), execEvent(id.Dev, id.Ino, "/bin/sh"))

	if sink.evs[0].Disposition != enforcer.DispDeny {
		t.Fatalf("disposition = %q, want deny on a gate error (fail-closed)", sink.evs[0].Disposition)
	}
	if n.Allowed(id) {
		t.Fatal("a gate error must never allow the inode")
	}
}

func TestObserveNeverConsultsGate(t *testing.T) {
	c, _, sink := testConfig(t, true /* observe */, nil)
	g := &fakeGate{decision: enforcer.DecisionAllow}
	c.Gate = g
	c.handle(context.Background(), execEvent(1, 20, "/usr/bin/curl"))
	if g.calls != 0 {
		t.Fatalf("observe posture consulted the gate %d times, want 0 (observe holds nothing)", g.calls)
	}
	if sink.evs[0].Disposition != enforcer.DispObserve {
		t.Fatalf("disposition = %q, want observe", sink.evs[0].Disposition)
	}
}

func dispOf(s *captureSink) enforcer.Disposition {
	if len(s.evs) == 0 {
		return "(none)"
	}
	return s.evs[0].Disposition
}

// TestGuardDeniesUnknownWithoutConsultingGate pins GUARD posture: an unknown
// binary is a silent deny - the gate is never consulted even when one is
// wired, nothing is held, and the inode is never allowed. Rules without
// friction: the posture for unattended agent runs.
func TestGuardDeniesUnknownWithoutConsultingGate(t *testing.T) {
	c, n, sink := testConfig(t, false, nil)
	c.Guard = true
	g := &fakeGate{decision: enforcer.DecisionAllow}
	c.Gate = g
	id := enforcer.FileID{Dev: 1, Ino: 23}
	c.handle(context.Background(), execEvent(id.Dev, id.Ino, "/usr/bin/curl"))

	if g.calls != 0 {
		t.Fatalf("guard posture consulted the gate %d times, want 0 (no approval path)", g.calls)
	}
	if len(sink.evs) != 1 || sink.evs[0].Disposition != enforcer.DispDeny {
		t.Fatalf("disposition = %q, want deny (guard hardens quarantine)", dispOf(sink))
	}
	if n.Allowed(id) {
		t.Fatal("guard must never allow an unknown inode")
	}
}

// TestGuardKeepsPolicyDenyAsDeny pins that guard changes nothing about an
// explicit policy deny: still a deny, still recorded as one.
func TestGuardKeepsPolicyDenyAsDeny(t *testing.T) {
	id := enforcer.FileID{Dev: 1, Ino: 10}
	c, _, sink := testConfig(t, false, map[enforcer.FileID]bool{id: true})
	c.Guard = true
	c.handle(context.Background(), execEvent(id.Dev, id.Ino, "/evil"))
	if sink.evs[0].Disposition != enforcer.DispDeny {
		t.Fatalf("disposition = %q, want deny", sink.evs[0].Disposition)
	}
}

// TestLearnedEventIsRecordedNeverResolved pins the safety of the learn plane at
// the runner: a learned exec event must not enter the verdict path. In enforce
// posture that path would quarantine it and consult the approval gate, and an
// approval grants the inode - turning a passive record of an unwatched workload
// into an allow. It must be recorded as "learned" and nothing else.
func TestLearnedEventIsRecordedNeverResolved(t *testing.T) {
	for _, observe := range []bool{true, false} {
		c, n, sink := testConfig(t, observe, nil)
		g := &fakeGate{decision: enforcer.DecisionAllow}
		c.Gate = g
		ev := execEvent(1, 77, "/opt/app/worker")
		ev.Learned = true
		c.handle(context.Background(), ev)
		if g.calls != 0 {
			t.Fatalf("observe=%v: a learned event consulted the gate %d times, want 0", observe, g.calls)
		}
		if got := dispOf(sink); got != enforcer.DispLearned {
			t.Fatalf("observe=%v: disposition = %q, want learned", observe, got)
		}
		if n.Allowed(enforcer.FileID{Dev: 1, Ino: 77}) {
			t.Fatalf("observe=%v: a learned event granted the inode", observe)
		}
	}
	// A learned non-exec event is not relabelled as a deny either.
	c, _, sink := testConfig(t, false, nil)
	c.handle(context.Background(), &enforcer.Event{Kind: enforcer.KindFileWrite, Target: "/var/log/x", Learned: true})
	if got := dispOf(sink); got != enforcer.DispLearned {
		t.Fatalf("learned file.write disposition = %q, want learned (never deny)", got)
	}
}
