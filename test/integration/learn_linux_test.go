//go:build linux && integration

package integration

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/interposed/engine/enforcer"
)

// ---- event tap -------------------------------------------------------------
// The harness drains the enforcer's event channel; these tests need to look at
// what was emitted, so the drain records into a bounded ring.

var (
	recMu  sync.Mutex
	recBuf []*enforcer.Event
)

func recordEvent(ev *enforcer.Event) {
	recMu.Lock()
	recBuf = append(recBuf, ev)
	if len(recBuf) > 8192 {
		recBuf = recBuf[len(recBuf)-4096:]
	}
	recMu.Unlock()
}

// eventsFor returns the recorded events for pid matching pred, waiting up to
// 2s for at least one (the ring buffer is asynchronous).
func eventsFor(pid int, pred func(*enforcer.Event) bool) []*enforcer.Event {
	deadline := time.Now().Add(2 * time.Second)
	for {
		var out []*enforcer.Event
		recMu.Lock()
		for _, ev := range recBuf {
			if ev.PID == pid && pred(ev) {
				out = append(out, ev)
			}
		}
		recMu.Unlock()
		if len(out) > 0 || time.Now().After(deadline) {
			return out
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// settle gives the ring buffer time to deliver anything still in flight, for
// tests that assert an event did NOT arrive.
func settle() { time.Sleep(300 * time.Millisecond) }

// ---- learn cgroup fixture --------------------------------------------------

const cgroupRoot = "/sys/fs/cgroup"

// learnCgroup creates a level-2 cgroup (slice/unit, the depth a systemd unit
// sits at) and returns its path and cgroup id. The id is the directory's inode,
// which is what bpf_get_current_ancestor_cgroup_id reports.
func learnCgroup(t *testing.T, name string) (string, uint64) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(cgroupRoot, "cgroup.controllers")); err != nil {
		t.Skip("cgroup v2 not mounted at /sys/fs/cgroup; the learn plane needs it")
	}
	dir := filepath.Join(cgroupRoot, "coretest.slice", name+".service")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir cgroup: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Remove(dir)
		_ = os.Remove(filepath.Dir(dir))
	})
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}
	return dir, st.Ino
}

func enterCgroup(t *testing.T, dir string, pid uint32) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(int(pid))), 0o644); err != nil {
		t.Fatalf("move pid %d into %s: %v", pid, dir, err)
	}
}

// learnOn turns the learn plane on for exactly the given cgroup ids and
// restores the off state when the test ends.
func learnOn(t *testing.T, ids ...uint64) {
	t.Helper()
	if err := E.ld.SetLearnCgroups(ids); err != nil {
		t.Fatalf("SetLearnCgroups: %v", err)
	}
	if err := E.ld.SetLearnHostNS(selfMountNS(t)); err != nil {
		t.Fatalf("SetLearnHostNS: %v", err)
	}
	if err := E.ld.SetLearnMode(true); err != nil {
		t.Fatalf("SetLearnMode: %v", err)
	}
	t.Cleanup(func() {
		_ = E.ld.SetLearnMode(false)
		_ = E.ld.SetLearnCgroups(nil)
	})
}

// selfMountNS is this process's mount namespace inode: the host namespace the
// helper children share.
func selfMountNS(t *testing.T) uint32 {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/mnt", &st); err != nil {
		t.Fatalf("stat mnt ns: %v", err)
	}
	return uint32(st.Ino)
}

// gatedPid is gated() that also reports the helper's pid, so a test can look
// up the events that process produced.
func (e *env) gatedPid(t *testing.T, prep func(pid uint32), args ...string) (int, int) {
	t.Helper()
	var pid int
	code := e.gated(t, func(p uint32) {
		pid = int(p)
		if prep != nil {
			prep(p)
		}
	}, args...)
	return code, pid
}

func isLearned(kind enforcer.EventKind) func(*enforcer.Event) bool {
	return func(ev *enforcer.Event) bool { return ev.Learned && ev.Kind == kind }
}

// ---- prerequisite: a connect event names its destination --------------------

// TestConnectEventCarriesDestination pins the fix for the learn loop's first
// blocker: a denied (or observed) egress used to be recorded with no target,
// so nobody could tell where the process tried to go.
func TestConnectEventCarriesDestination(t *testing.T) {
	code, pid := E.gatedPid(t, E.watch, "connect", E.deniedIP, fmt.Sprint(E.deniedPort))
	if code != exitBlocked {
		t.Fatalf("watched connect to the denied endpoint: exit %d, want %d", code, exitBlocked)
	}
	evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindConnect })
	if len(evs) == 0 {
		t.Fatal("no connect event recorded for the denied connect")
	}
	ev := evs[0]
	if ev.Dest == nil {
		t.Fatal("connect event carries no destination")
	}
	if !ev.Dest.IP.Equal(net.ParseIP(E.deniedIP)) || int(ev.Dest.Port) != E.deniedPort {
		t.Fatalf("destination = %s:%d, want %s:%d", ev.Dest.IP, ev.Dest.Port, E.deniedIP, E.deniedPort)
	}
	want := net.JoinHostPort(E.deniedIP, fmt.Sprint(E.deniedPort))
	if ev.Target != want {
		t.Fatalf("target = %q, want %q", ev.Target, want)
	}
	if ev.Learned {
		t.Fatal("a watched process's deny must not be labelled learned")
	}
}

// TestEventCarriesUidAndCgroup pins the workload identity on the wire: without
// a cgroup id nothing ties an event to a service.
func TestEventCarriesUidAndCgroup(t *testing.T) {
	dir, id := learnCgroup(t, "ident")
	code, pid := E.gatedPid(t, func(p uint32) {
		enterCgroup(t, dir, p)
		E.watch(p)
	}, "connect", E.deniedIP, fmt.Sprint(E.deniedPort))
	if code != exitBlocked {
		t.Fatalf("exit %d, want blocked", code)
	}
	evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindConnect })
	if len(evs) == 0 {
		t.Fatal("no event")
	}
	if evs[0].CgroupID != id {
		t.Fatalf("cgroup id = %d, want %d (the level-2 unit cgroup)", evs[0].CgroupID, id)
	}
	if evs[0].UID != os.Geteuid() {
		t.Fatalf("uid = %d, want %d", evs[0].UID, os.Geteuid())
	}
}

// ---- the learn plane --------------------------------------------------------

// TestLearnRecordsUnwatchedWorkload: a process that is NOT watched, sitting in
// a learn cgroup, has its connect, write-open and exec recorded.
func TestLearnRecordsUnwatchedWorkload(t *testing.T) {
	dir, id := learnCgroup(t, "record")
	learnOn(t, id)
	enter := func(p uint32) { enterCgroup(t, dir, p) }

	code, pid := E.gatedPid(t, enter, "connect", E.allowedIP, fmt.Sprint(E.allowedPt))
	if code != exitOK {
		t.Fatalf("learn-cgroup connect: exit %d, want ok", code)
	}
	evs := eventsFor(pid, isLearned(enforcer.KindConnect))
	if len(evs) != 1 {
		t.Fatalf("learned connect events = %d, want 1", len(evs))
	}
	if evs[0].Dest == nil || int(evs[0].Dest.Port) != E.allowedPt {
		t.Fatalf("learned connect destination = %+v, want port %d", evs[0].Dest, E.allowedPt)
	}
	if evs[0].CgroupID != id {
		t.Fatalf("learned event cgroup = %d, want %d", evs[0].CgroupID, id)
	}
	if evs[0].WouldDeny {
		t.Fatal("a learned event carries no verdict; WouldDeny must be false")
	}

	f := filepath.Join(E.tmp, "learn-write")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, pid = E.gatedPid(t, enter, "openw", f)
	if code != exitOK {
		t.Fatalf("learn-cgroup write-open: exit %d, want ok", code)
	}
	evs = eventsFor(pid, isLearned(enforcer.KindFileWrite))
	if len(evs) != 1 || evs[0].Target != f {
		t.Fatalf("learned write events = %v, want one for %s", targets(evs), f)
	}
	if evs[0].ForeignNS {
		t.Fatal("a write from the host mount namespace was tagged foreign")
	}

	p := E.payload(t, "learn-exec")
	code, pid = E.gatedPid(t, enter, "exec", p)
	if code != exitOK {
		t.Fatalf("learn-cgroup exec: exit %d, want ok", code)
	}
	evs = eventsFor(pid, isLearned(enforcer.KindExec))
	if len(evs) != 1 || evs[0].Target != p || evs[0].FileID.Zero() {
		t.Fatalf("learned exec events = %v, want one for %s with an inode", targets(evs), p)
	}
}

// TestLearnRecordsDeletesAndRenames: a learn-cgroup process that removes a
// file or renames one has that recorded with the path, and is not stopped. A
// rename records both names: the one that went away and the one that appeared.
func TestLearnRecordsDeletesAndRenames(t *testing.T) {
	dir, id := learnCgroup(t, "mutate")
	learnOn(t, id)
	enter := func(p uint32) { enterCgroup(t, dir, p) }

	victim := filepath.Join(E.tmp, "learn-unlink")
	if err := os.WriteFile(victim, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, pid := E.gatedPid(t, enter, "unlink", victim)
	if code != exitOK {
		t.Fatalf("learn-cgroup unlink: exit %d, want ok (learning must never gate)", code)
	}
	if _, err := os.Stat(victim); !os.IsNotExist(err) {
		t.Fatal("the unlink did not happen")
	}
	evs := eventsFor(pid, isLearned(enforcer.KindFileDelete))
	if len(evs) != 1 || evs[0].Target != victim {
		t.Fatalf("learned delete events = %v, want one for %s", targets(evs), victim)
	}
	if evs[0].CgroupID != id || evs[0].WouldDeny {
		t.Fatalf("learned delete: cgroup %d (want %d), WouldDeny %v (want false)", evs[0].CgroupID, id, evs[0].WouldDeny)
	}

	from := filepath.Join(E.tmp, "learn-rename-from")
	to := filepath.Join(E.tmp, "learn-rename-to")
	_ = os.Remove(to)
	if err := os.WriteFile(from, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, pid = E.gatedPid(t, enter, "rename", from, to)
	if code != exitOK {
		t.Fatalf("learn-cgroup rename: exit %d, want ok", code)
	}
	settle() // eventsFor returns at the FIRST match; a rename is two events
	evs = eventsFor(pid, isLearned(enforcer.KindFileWrite))
	got := map[string]bool{}
	for _, ev := range evs {
		got[ev.Target] = true
	}
	if !got[from] || !got[to] {
		t.Fatalf("a learned rename must record both names, got %v, want %s and %s", targets(evs), from, to)
	}
}

// TestLearnRecordsTwoNewNamesInOneDirectoryAsTwo: a name that does not exist
// yet has no inode to key the dedup on. Two different new names must still be
// two records, or a service's second file would vanish from its profile.
func TestLearnRecordsTwoNewNamesInOneDirectoryAsTwo(t *testing.T) {
	dir, id := learnCgroup(t, "newnames")
	learnOn(t, id)
	enter := func(p uint32) { enterCgroup(t, dir, p) }
	for _, n := range []string{"a", "b"} {
		from := filepath.Join(E.tmp, "learn-two-src-"+n)
		to := filepath.Join(E.tmp, "learn-two-dst-"+n)
		_ = os.Remove(to)
		if err := os.WriteFile(from, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, pid := E.gatedPid(t, enter, "rename", from, to)
		if code != exitOK {
			t.Fatalf("rename %s: exit %d", n, code)
		}
		seen := false
		for _, ev := range eventsFor(pid, isLearned(enforcer.KindFileWrite)) {
			if ev.Target == to {
				seen = true
			}
		}
		if !seen {
			t.Fatalf("the new name %s was not recorded", to)
		}
	}
}

// TestLearnNeverGatesTheWorkload is the safety property: a learn-cgroup process
// is not subject to ANYTHING a watched process is. It reaches an endpoint that
// is denied to watched processes and opens a raw socket (hard-denied to a
// watched process in every posture), exactly as any unwatched process would.
func TestLearnNeverGatesTheWorkload(t *testing.T) {
	dir, id := learnCgroup(t, "passive")
	learnOn(t, id)
	enter := func(p uint32) { enterCgroup(t, dir, p) }

	if got := E.gated(t, enter, "connect", E.deniedIP, fmt.Sprint(E.deniedPort)); got != exitOK {
		t.Fatalf("learn-cgroup connect to an endpoint denied to WATCHED processes: exit %d, want ok (learning must not gate)", got)
	}
	// Control: the same raw socket is refused to a watched process.
	if got := E.gated(t, E.watch, "raw"); got != exitBlocked {
		t.Fatalf("control: watched raw socket: exit %d, want blocked", got)
	}
	if got := E.gated(t, enter, "raw"); got != exitOK {
		t.Fatalf("learn-cgroup raw socket: exit %d, want ok (the integrity floor is for watched processes only)", got)
	}
}

// TestLearnKeepsTheGlobalDeny: learning must not LOOSEN anything either. A
// denied inode is denied to every process; being in a learn cgroup changes
// nothing about that.
func TestLearnKeepsTheGlobalDeny(t *testing.T) {
	dir, id := learnCgroup(t, "global")
	learnOn(t, id)
	p := E.payload(t, "learn-denied-exec")
	if err := E.ld.DenyBinary(p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = E.ld.UndenyBinary(p) })
	if got := E.gated(t, func(pid uint32) { enterCgroup(t, dir, pid) }, "exec", p); got != exitBlocked {
		t.Fatalf("learn-cgroup exec of a globally denied binary: exit %d, want blocked", got)
	}
}

// TestWatchedProcessInLearnCgroupStaysEnforced: the two planes do not mix. A
// watched process is enforced even when its cgroup is being learned from, and
// its events are verdicts, not learned records.
func TestWatchedProcessInLearnCgroupStaysEnforced(t *testing.T) {
	dir, id := learnCgroup(t, "mixed")
	learnOn(t, id)
	code, pid := E.gatedPid(t, func(p uint32) {
		enterCgroup(t, dir, p)
		E.watch(p)
	}, "connect", E.deniedIP, fmt.Sprint(E.deniedPort))
	if code != exitBlocked {
		t.Fatalf("watched process in a learn cgroup: exit %d, want blocked", code)
	}
	settle()
	if evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Learned }); len(evs) != 0 {
		t.Fatalf("watched process produced %d learned events, want 0", len(evs))
	}
}

// TestLearnOffRecordsNothing: with the mode off, a process in a listed cgroup
// produces no learned events. The mode is the kill switch.
func TestLearnOffRecordsNothing(t *testing.T) {
	dir, id := learnCgroup(t, "off")
	learnOn(t, id)
	if err := E.ld.SetLearnMode(false); err != nil {
		t.Fatal(err)
	}
	code, pid := E.gatedPid(t, func(p uint32) { enterCgroup(t, dir, p) }, "connect", E.allowedIP, fmt.Sprint(E.allowedPt))
	if code != exitOK {
		t.Fatalf("exit %d, want ok", code)
	}
	settle()
	if evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Learned }); len(evs) != 0 {
		t.Fatalf("learn mode off, got %d learned events", len(evs))
	}
}

// TestLearnIgnoresProcessesOutsideTheLearnCgroups: mode on, but the process is
// in a cgroup that was not listed.
func TestLearnIgnoresProcessesOutsideTheLearnCgroups(t *testing.T) {
	_, listed := learnCgroup(t, "listed")
	other, _ := learnCgroup(t, "unlisted")
	learnOn(t, listed)
	code, pid := E.gatedPid(t, func(p uint32) { enterCgroup(t, other, p) }, "connect", E.allowedIP, fmt.Sprint(E.allowedPt))
	if code != exitOK {
		t.Fatalf("exit %d, want ok", code)
	}
	settle()
	if evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Learned }); len(evs) != 0 {
		t.Fatalf("process outside the learn cgroups produced %d learned events", len(evs))
	}
}

// TestLearnRecordsARepeatedObjectOnce: the in-kernel quiet window collapses a
// hot path. Two processes of one unit connecting to the same destination inside
// the window produce one record, not two.
func TestLearnRecordsARepeatedObjectOnce(t *testing.T) {
	dir, id := learnCgroup(t, "dedup")
	learnOn(t, id)
	enter := func(p uint32) { enterCgroup(t, dir, p) }
	// A destination no other test in this cgroup has used.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go acceptLoop(l)
	_, ps, _ := net.SplitHostPort(l.Addr().String())

	_, pid1 := E.gatedPid(t, enter, "connect", "127.0.0.1", ps)
	_, pid2 := E.gatedPid(t, enter, "connect", "127.0.0.1", ps)
	first := eventsFor(pid1, isLearned(enforcer.KindConnect))
	settle()
	second := eventsFor(pid2, isLearned(enforcer.KindConnect))
	if len(first) != 1 || len(second) != 0 {
		t.Fatalf("learned events: first process %d, second %d; want 1 and 0", len(first), len(second))
	}
}

func targets(evs []*enforcer.Event) []string {
	out := make([]string, 0, len(evs))
	for _, ev := range evs {
		out = append(out, ev.Target)
	}
	return out
}

// TestLearnedPathOutsideTheHostNamespaceIsTaggedForeign: a path is only a host
// path when the task sees the host's mount tree. When the kernel's notion of
// the host namespace does not match the task's (here: it is set to a value that
// matches nothing, which is also the state before the daemon sets it), a
// learned path is tagged foreign so userspace never proposes it as a host path.
func TestLearnedPathOutsideTheHostNamespaceIsTaggedForeign(t *testing.T) {
	dir, id := learnCgroup(t, "foreign")
	learnOn(t, id)
	if err := E.ld.SetLearnHostNS(1); err != nil { // no namespace has inum 1
		t.Fatal(err)
	}
	f := filepath.Join(E.tmp, "learn-foreign")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, pid := E.gatedPid(t, func(p uint32) { enterCgroup(t, dir, p) }, "openw", f)
	if code != exitOK {
		t.Fatalf("exit %d, want ok", code)
	}
	evs := eventsFor(pid, isLearned(enforcer.KindFileWrite))
	if len(evs) != 1 || !evs[0].ForeignNS {
		t.Fatalf("want one learned write tagged foreign, got %d (foreign=%v)", len(evs), len(evs) > 0 && evs[0].ForeignNS)
	}
	// A connect has no path; the namespace does not apply to it.
	code, pid = E.gatedPid(t, func(p uint32) { enterCgroup(t, dir, p) }, "connect", E.allowedIP, fmt.Sprint(E.allowedPt))
	if code != exitOK {
		t.Fatalf("exit %d, want ok", code)
	}
	if evs := eventsFor(pid, isLearned(enforcer.KindConnect)); len(evs) != 1 || evs[0].ForeignNS {
		t.Fatalf("a learned connect must not be tagged foreign: %d events", len(evs))
	}
}
