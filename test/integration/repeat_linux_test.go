//go:build linux && integration

package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/loader"
)

// ---- repeat suppression (HARDENING M4) --------------------------------------
// A watched process that floods one refused action must not be able to fill the
// event ring and so hide a DIFFERENT action after it. Per repeat window a task
// emits at most EventRepeatBurst identical events; the rest are suppressed
// before the ring reserve. Every distinct event still goes through, and every
// verdict is unchanged.

const burst = loader.EventRepeatBurst

// targetEvents is every recorded event of pid naming target, after letting the
// ring deliver what is in flight.
func targetEvents(pid int, target string) []*enforcer.Event {
	settle()
	return eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Target == target })
}

// withRepeatWindow runs the rest of the test with window d and restores the
// default afterwards.
func withRepeatWindow(t *testing.T, d time.Duration) {
	t.Helper()
	if err := E.ld.SetEventRepeatWindow(d); err != nil {
		t.Fatalf("SetEventRepeatWindow(%v): %v", d, err)
	}
	t.Cleanup(func() { _ = E.ld.SetEventRepeatWindow(loader.DefaultEventRepeatWindow) })
}

func TestFloodOfIdenticalDenialsDoesNotHideADistinctOne(t *testing.T) {
	const n = 5000
	for _, observe := range []bool{true, false} {
		name := "enforce"
		if observe {
			name = "observe"
		}
		t.Run(name, func(t *testing.T) {
			flood := E.dataFile(t, "m4-flood-"+name+".txt", "x")
			distinct := E.dataFile(t, "m4-distinct-"+name+".txt", "x")
			if err := E.ld.SetObserveMode(observe); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = E.ld.SetObserveMode(false) }()

			sup0, drop0 := E.ld.Suppressed(), E.ld.Dropped()
			code, pid := E.gatedPid(t, E.watch, "openw-flood-then", flood, fmtInt(n), distinct)
			// The verdict is untouched: a denial is still a denial.
			want := exitBlocked
			if observe {
				want = exitOK
			}
			if code != want {
				t.Fatalf("%s: the distinct write-open exited %d, want %d", name, code, want)
			}

			got := targetEvents(pid, distinct)
			if len(got) != 1 {
				t.Fatalf("%s: the distinct write-open after %d identical ones produced %d events, want 1", name, n, len(got))
			}
			if got[0].WouldDeny != observe {
				t.Errorf("%s: the distinct event has WouldDeny=%v, want %v", name, got[0].WouldDeny, observe)
			}
			fl := targetEvents(pid, flood)
			// One burst per window: the flood runs well under a few seconds.
			if len(fl) < burst || len(fl) > 5*burst {
				t.Errorf("%s: %d identical write-opens produced %d events, want %d..%d (one burst per window)", name, n, len(fl), burst, 5*burst)
			}
			sup := E.ld.Suppressed() - sup0
			if sup < uint64(n-len(fl)) {
				t.Errorf("%s: Suppressed grew by %d, want at least %d", name, sup, n-len(fl))
			}
			if d := E.ld.Dropped() - drop0; d != 0 {
				t.Errorf("%s: Dropped grew by %d during the flood, want 0 (repeats must not take ring space)", name, d)
			}
		})
	}
}

func TestRepeatIsEmittedAgainAfterTheWindow(t *testing.T) {
	f := E.dataFile(t, "m4-again.txt", "x")
	b := fmtInt(burst)

	// Up to the burst, every identical denial is an event.
	sup0 := E.ld.Suppressed()
	code, pid := E.gatedPid(t, E.watch, "openw-n", f, b)
	if code != exitBlocked {
		t.Fatalf("burst: exit %d, want %d", code, exitBlocked)
	}
	if got := targetEvents(pid, f); len(got) != burst {
		t.Fatalf("%d identical denials produced %d events, want all %d", burst, len(got), burst)
	}
	if d := E.ld.Suppressed() - sup0; d != 0 {
		t.Errorf("within the burst: Suppressed grew by %d, want 0", d)
	}

	// Past the burst inside one window: the rest are suppressed, still denied.
	sup0 = E.ld.Suppressed()
	code, pid = E.gatedPid(t, E.watch, "openw-gap", f, "100", fmtInt(2*burst))
	if code != exitBlocked {
		t.Fatalf("past the burst: exit %d, want %d (still denied)", code, exitBlocked)
	}
	if got := targetEvents(pid, f); len(got) != burst {
		t.Fatalf("%d identical denials in one window produced %d events, want %d", 4*burst, len(got), burst)
	}
	if d := E.ld.Suppressed() - sup0; d != uint64(3*burst) {
		t.Errorf("past the burst: Suppressed grew by %d, want %d", d, 3*burst)
	}

	// Past the window: a new burst is emitted.
	code, pid = E.gatedPid(t, E.watch, "openw-gap", f,
		fmtInt(int(loader.DefaultEventRepeatWindow/time.Millisecond)+300), fmtInt(2*burst))
	if code != exitBlocked {
		t.Fatalf("past the window: exit %d, want %d", code, exitBlocked)
	}
	if got := targetEvents(pid, f); len(got) != 2*burst {
		t.Fatalf("two floods a window apart produced %d events, want %d (one burst each)", len(got), 2*burst)
	}

	// Window 0 turns suppression off: every one is emitted.
	withRepeatWindow(t, 0)
	sup0 = E.ld.Suppressed()
	code, pid = E.gatedPid(t, E.watch, "openw-n", f, fmtInt(3*burst))
	if code != exitBlocked {
		t.Fatalf("window 0: exit %d, want %d", code, exitBlocked)
	}
	if got := targetEvents(pid, f); len(got) != 3*burst {
		t.Fatalf("window 0: %d identical denials produced %d events, want all", 3*burst, len(got))
	}
	if d := E.ld.Suppressed() - sup0; d != 0 {
		t.Errorf("window 0: Suppressed grew by %d, want 0", d)
	}
}

func TestSuppressionIsPerProcess(t *testing.T) {
	f := E.dataFile(t, "m4-shared.txt", "x")
	// A floods f for longer than B takes to run.
	var (
		wg    sync.WaitGroup
		apid  int
		acode int
	)
	started := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		acode, apid = E.gatedPid(t, func(p uint32) { E.watch(p); close(started) }, "openw-n", f, "2000000")
	}()
	<-started
	time.Sleep(200 * time.Millisecond) // A has emitted its first and is suppressing
	sup0 := E.ld.Suppressed()
	bcode, bpid := E.gatedPid(t, E.watch, "openw", f)
	aliveAfterB := E.ld.Suppressed() > sup0 // A was still flooding while B ran
	wg.Wait()

	if bcode != exitBlocked || acode != exitBlocked {
		t.Fatalf("exits A=%d B=%d, want both %d", acode, bcode, exitBlocked)
	}
	if !aliveAfterB {
		t.Fatalf("A was not flooding while B ran (no suppression observed); the test proved nothing")
	}
	if got := targetEvents(bpid, f); len(got) != 1 {
		t.Fatalf("B's single denial of the path A is flooding produced %d events, want 1", len(got))
	}
	if got := targetEvents(apid, f); len(got) < 1 {
		t.Fatalf("A's flood produced no event at all, want at least one")
	}
}

func TestDistinctTargetsAreNeverSuppressed(t *testing.T) {
	dir := mkdir(t, "m4-distinct")
	// More distinct targets than the per-task slots, each once, then a
	// hardlink name of the first (same inode, different name: a different
	// event), then the last one 20 more times (identical: the control that
	// suppression is on in this very process).
	var paths []string
	for i := 0; i < 20; i++ {
		p := filepath.Join(dir, fmt.Sprintf("t%02d.txt", i))
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	alias := filepath.Join(dir, "alias.txt")
	if err := os.Link(paths[0], alias); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"openw-each"}, paths...)
	args = append(args, alias)
	for i := 0; i < 20; i++ {
		args = append(args, paths[19])
	}

	sup0 := E.ld.Suppressed()
	code, pid := E.gatedPid(t, E.watch, args...)
	if code != exitBlocked {
		t.Fatalf("exit %d, want %d", code, exitBlocked)
	}
	for _, p := range paths[:19] {
		if got := targetEvents(pid, p); len(got) != 1 {
			t.Errorf("%s: %d events, want exactly 1", filepath.Base(p), len(got))
		}
	}
	if got := targetEvents(pid, alias); len(got) != 1 {
		t.Errorf("the hardlink name of an already-reported inode: %d events, want 1", len(got))
	}
	if got := targetEvents(pid, paths[19]); len(got) != burst {
		t.Errorf("the last path opened 21 times: %d events, want %d (one burst)", len(got), burst)
	}
	if d := E.ld.Suppressed() - sup0; d != uint64(21-burst) {
		t.Errorf("Suppressed grew by %d, want exactly %d (the repeats of the last path past the burst)", d, 21-burst)
	}
}
