//go:build linux && integration

// Kernel tests for the platform-extension surface (loader/parity_linux.go):
// egress handles, a real egress-only watch, the silent path deny, the timed
// unlock window, deny by name with containment, tree-scoped approvals, and
// policy replace. Each test names the behaviour it pins and is written to fail
// if the code behind it is removed.
package integration

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/loader"
	"github.com/interposed/engine/policy"
)

// ---- fixtures ---------------------------------------------------------------

// handleSeq hands out egress handles. A handle is never reused within a loader
// lifetime (the loader refuses a cleared one), so every test takes fresh ones.
var handleSeq atomic.Uint32

func newHandle() uint32 { return 1000 + handleSeq.Add(1) }

// listenAt opens a TCP listener on ip (any loopback address works on Linux)
// and returns its port as a string.
func listenAt(t *testing.T, ip string) string {
	t.Helper()
	l, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Fatalf("listen on %s: %v", ip, err)
	}
	t.Cleanup(func() { l.Close() })
	go acceptLoop(l)
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

func portNum(t *testing.T, s string) uint16 {
	t.Helper()
	return uint16(mustPort(s))
}

// sleeper starts an unwatched long-running process to act as a signal or
// ptrace target, and returns its pid as a string.
func sleeper(t *testing.T) (*exec.Cmd, string) {
	t.Helper()
	c := exec.Command("sleep", "60")
	if err := c.Start(); err != nil {
		t.Skipf("cannot start sleeper: %v", err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _, _ = c.Process.Wait() })
	return c, fmtInt(c.Process.Pid)
}

func alive(c *exec.Cmd) bool { return c.Process.Signal(syscall.Signal(0)) == nil }

// restoreBaseline puts back the posture setup() established, for tests that
// replace or clear the programmed policy.
func restoreBaseline(t *testing.T) {
	t.Helper()
	if err := E.ld.SetObserveMode(false); err != nil {
		t.Errorf("restore enforce: %v", err)
	}
	if err := E.ld.DefaultEgress(true); err != nil {
		t.Errorf("restore egress default: %v", err)
	}
	if err := E.ld.DenyEgress(net.ParseIP(E.deniedIP), uint16(E.deniedPort)); err != nil {
		t.Errorf("restore the baseline deny: %v", err)
	}
}

// noEvents fails if any event was recorded for pid.
func noEvents(t *testing.T, pid int, what string) {
	t.Helper()
	settle()
	recMu.Lock()
	defer recMu.Unlock()
	for _, ev := range recBuf {
		if ev.PID == pid {
			t.Errorf("%s: an event was emitted for pid %d (kind %v, target %q); want none", what, pid, ev.Kind, ev.Target)
			return
		}
	}
}

// ---- 1. per-handle egress ----------------------------------------------------

// A handle-tagged process reaches what its own handle lists and nothing else,
// even though the machine-global default is allow; and one handle's list does
// not open anything for another handle.
func TestHandleEgressReachesOnlyItsOwnAllowList(t *testing.T) {
	other := listenAt(t, "127.0.0.1")
	h1, h2 := newHandle(), newHandle()
	lo := net.ParseIP("127.0.0.1")
	if err := E.ld.AllowEgressFor(h1, lo, uint16(E.allowedPt)); err != nil {
		t.Fatalf("AllowEgressFor h1: %v", err)
	}
	if err := E.ld.AllowEgressFor(h2, lo, portNum(t, other)); err != nil {
		t.Fatalf("AllowEgressFor h2: %v", err)
	}
	defer func() { _ = E.ld.ClearEgressHandle(h1); _ = E.ld.ClearEgressHandle(h2) }()
	under := func(h uint32) func(uint32) {
		return func(pid uint32) {
			if err := E.ld.WatchEgressHandle(pid, h); err != nil {
				t.Fatalf("WatchEgressHandle: %v", err)
			}
		}
	}
	if got := E.gated(t, under(h1), "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Errorf("h1 to its own listed port: exit %d, want 0", got)
	}
	// Default egress is ALLOW machine-wide; a handle still default-denies.
	if got := E.gated(t, under(h1), "connect", "127.0.0.1", other); got != exitBlocked {
		t.Errorf("h1 to a port only h2 lists: exit %d, want %d (a handle sees only its own list)", got, exitBlocked)
	}
	if got := E.gated(t, under(h2), "connect", "127.0.0.1", other); got != exitOK {
		t.Errorf("h2 to its own listed port: exit %d, want 0", got)
	}
	if got := E.gated(t, under(h2), "udp", E.allowedIP, E.aport()); got != exitBlocked {
		t.Errorf("h2 sendto a port only h1 lists: exit %d, want %d", got, exitBlocked)
	}
	// The same destinations are reachable for an egress-only process with NO
	// handle (machine-global tables, default allow): the handle is what denied.
	if got := E.gated(t, E.watchEgress, "connect", "127.0.0.1", other); got != exitOK {
		t.Errorf("egress-only without a handle: exit %d, want 0 (global default allow)", got)
	}
}

// The handle rides the watch mark across fork: a child, and an orphaned
// grandchild, are judged against the same list.
func TestHandleEgressIsInheritedAtFork(t *testing.T) {
	other := listenAt(t, "127.0.0.1")
	h := newHandle()
	if err := E.ld.AllowEgressFor(h, net.ParseIP("127.0.0.1"), uint16(E.allowedPt)); err != nil {
		t.Fatalf("AllowEgressFor: %v", err)
	}
	defer func() { _ = E.ld.ClearEgressHandle(h) }()
	under := func(pid uint32) {
		if err := E.ld.WatchEgressHandle(pid, h); err != nil {
			t.Fatalf("WatchEgressHandle: %v", err)
		}
	}
	if got := E.gated(t, under, "forked", "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Errorf("child to the handle's listed port: exit %d, want 0", got)
	}
	if got := E.gated(t, under, "forked", "connect", "127.0.0.1", other); got != exitBlocked {
		t.Errorf("child to an unlisted port: exit %d, want %d (handle inherited)", got, exitBlocked)
	}
	if got := E.gated(t, under, "dblfork-connect", "127.0.0.1", other); got != exitBlocked {
		t.Errorf("orphaned grandchild to an unlisted port: exit %d, want %d", got, exitBlocked)
	}
}

// A handle's list cannot open what the box denies: the exact deny, the
// link-local floor and the private floor all rank above it.
func TestHandleEgressCannotOpenGlobalDenyOrFloors(t *testing.T) {
	h := newHandle()
	defer func() { _ = E.ld.ClearEgressHandle(h) }()
	for _, a := range []struct {
		ip   string
		port uint16
	}{
		{E.deniedIP, uint16(E.deniedPort)}, // machine exact deny
		{"169.254.169.254", 80},            // link-local floor
		{"10.255.255.1", 9},                // private floor
	} {
		if err := E.ld.AllowEgressFor(h, net.ParseIP(a.ip), a.port); err != nil {
			t.Fatalf("AllowEgressFor %s: %v", a.ip, err)
		}
	}
	under := func(pid uint32) {
		if err := E.ld.WatchEgressHandle(pid, h); err != nil {
			t.Fatalf("WatchEgressHandle: %v", err)
		}
	}
	if got := E.gated(t, under, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Errorf("handle-listed but machine-denied port: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, under, "udp", "169.254.169.254", "80"); got != exitBlocked {
		t.Errorf("handle-listed link-local address: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, under, "udp", "10.255.255.1", "9"); got != exitBlocked {
		t.Errorf("handle-listed private address: exit %d, want %d", got, exitBlocked)
	}
}

// Clearing a handle empties its list (a process still tagged with it reaches
// nothing) and retires the number for the loader's lifetime.
func TestClearedHandleDeniesEverythingAndIsNeverReused(t *testing.T) {
	h := newHandle()
	if err := E.ld.AllowEgressFor(h, net.ParseIP("127.0.0.1"), uint16(E.allowedPt)); err != nil {
		t.Fatalf("AllowEgressFor: %v", err)
	}
	cleared := func(pid uint32) {
		if err := E.ld.WatchEgressHandle(pid, h); err != nil {
			t.Fatalf("WatchEgressHandle: %v", err)
		}
		if err := E.ld.ClearEgressHandle(h); err != nil {
			t.Fatalf("ClearEgressHandle: %v", err)
		}
	}
	if got := E.gated(t, cleared, "connect", E.allowedIP, E.aport()); got != exitBlocked {
		t.Errorf("tagged process after its handle was cleared: exit %d, want %d", got, exitBlocked)
	}
	if err := E.ld.AllowEgressFor(h, net.ParseIP("127.0.0.1"), 1); !errors.Is(err, loader.ErrHandleRetired) {
		t.Errorf("AllowEgressFor on a cleared handle: %v, want ErrHandleRetired", err)
	}
	if err := E.ld.WatchEgressHandle(uint32(os.Getpid()), h); !errors.Is(err, loader.ErrHandleRetired) {
		_ = E.ld.UnwatchEgress(uint32(os.Getpid()))
		t.Errorf("WatchEgressHandle on a cleared handle: %v, want ErrHandleRetired", err)
	}
	if err := E.ld.WatchEgressHandle(uint32(os.Getpid()), 1); err == nil {
		_ = E.ld.UnwatchEgress(uint32(os.Getpid()))
		t.Errorf("WatchEgressHandle accepted the reserved handle 1")
	}
}

// The hosts convenience resolves names into the handle's list on the given
// ports, reports what did not resolve, and a single entry can be removed.
func TestHandleHostsResolveIntoTheListAndCanBeRemoved(t *testing.T) {
	h := newHandle()
	defer func() { _ = E.ld.ClearEgressHandle(h) }()
	resolve := staticHosts(map[string]string{"shim.hn.test": "127.0.0.1"})
	failed, err := E.ld.AllowEgressHostsFor(h, []string{"shim.hn.test", "gone.hn.test"}, []uint16{uint16(E.allowedPt)}, resolve)
	if err != nil {
		t.Fatalf("AllowEgressHostsFor: %v", err)
	}
	if len(failed) != 1 || failed[0] != "gone.hn.test" {
		t.Errorf("failed = %v, want [gone.hn.test]", failed)
	}
	under := func(pid uint32) {
		if err := E.ld.WatchEgressHandle(pid, h); err != nil {
			t.Fatalf("WatchEgressHandle: %v", err)
		}
	}
	if got := E.gated(t, under, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Errorf("resolved host on its port: exit %d, want 0", got)
	}
	if err := E.ld.ForgetEgressFor(h, net.ParseIP("127.0.0.1"), uint16(E.allowedPt)); err != nil {
		t.Fatalf("ForgetEgressFor: %v", err)
	}
	if got := E.gated(t, under, "connect", E.allowedIP, E.aport()); got != exitBlocked {
		t.Errorf("after ForgetEgressFor: exit %d, want %d", got, exitBlocked)
	}
}

// ---- 2. a real egress-only watch --------------------------------------------

// An egress-only process writes, deletes and creates files that a fully
// watched process may not.
func TestEgressOnlyProcessIsNotFileGated(t *testing.T) {
	f := E.dataFile(t, "egress-only-write.txt", "x")
	if got := E.gated(t, E.watch, "openw", f); got != exitBlocked {
		t.Fatalf("control: a fully watched write must be blocked here, got exit %d", got)
	}
	if got := E.gated(t, E.watchEgress, "openw", f); got != exitOK {
		t.Errorf("egress-only write: exit %d, want 0 (files are not gated)", got)
	}
	if got := E.gated(t, E.watchEgress, "mkdirp", filepath.Join(E.tmp, "egress-only-dir")); got != exitOK {
		t.Errorf("egress-only mkdir: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watchEgress, "forked", "unlink", f); got != exitOK {
		t.Errorf("egress-only child unlink: exit %d, want 0 (the mode is inherited)", got)
	}
}

// An egress-only process may exec a binary no policy allows.
func TestEgressOnlyProcessIsNotExecGated(t *testing.T) {
	p := E.payload(t, "egress-only-payload")
	if got := E.gated(t, E.watch, "exec", p); got != exitBlocked {
		t.Fatalf("control: a fully watched exec of an unknown binary must be blocked, got exit %d", got)
	}
	if got := E.gated(t, E.watchEgress, "exec", p); got != exitOK {
		t.Errorf("egress-only exec: exit %d, want 0", got)
	}
	// The global deny still reaches it, as it reaches every process.
	if err := E.ld.DenyBinary(p); err != nil {
		t.Fatalf("DenyBinary: %v", err)
	}
	defer func() { _ = E.ld.UndenyBinary(p) }()
	if got := E.gated(t, E.watchEgress, "exec", p); got != exitBlocked {
		t.Errorf("egress-only exec of a denied binary: exit %d, want %d", got, exitBlocked)
	}
}

// None of the non-egress rules apply: socket families, AF_UNIX under
// default-deny, ptrace of an ordinary process, receiving a socket fd.
func TestEgressOnlyProcessKeepsSocketsPtraceUnixAndFdPass(t *testing.T) {
	if got := E.gated(t, E.watch, "raw"); got != exitBlocked {
		t.Fatalf("control: a fully watched raw socket must be blocked, got exit %d", got)
	}
	// The family limits that ARE egress rules still bind an egress-only
	// process (raw IP, SCTP, packet sockets carry traffic the egress decision
	// never sees); the rest do not.
	if got := E.gated(t, E.watchEgress, "raw"); got != exitBlocked {
		t.Errorf("egress-only raw IP socket: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watchEgress, "netlink", "12"); got != exitOK {
		t.Errorf("egress-only NETLINK_NETFILTER socket: exit %d, want 0", got)
	}
	_, target := sleeper(t)
	if got := E.gated(t, E.watch, "ptrace", target); got != exitBlocked {
		t.Fatalf("control: a fully watched ptrace must be blocked, got exit %d", got)
	}
	// ptrace is not gated for an egress-only process inside its own tree. An
	// attach to a process OUTSIDE its tree is refused: that is an egress rule
	// (the target would connect on its behalf under other egress rules).
	if got := E.gated(t, E.watchEgress, "ptrace-child"); got != exitOK {
		t.Errorf("egress-only ptrace of its own child: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watchEgress, "ptrace", target); got != exitBlocked {
		t.Errorf("egress-only attach to a process outside its tree: exit %d, want %d", got, exitBlocked)
	}

	// AF_UNIX under egress default-deny: gated for a fully watched process,
	// left alone for an egress-only one.
	sock := filepath.Join(E.tmp, "egress-only.dgram")
	os.Remove(sock)
	pc, err := net.ListenPacket("unixgram", sock)
	if err != nil {
		t.Fatalf("unixgram listen: %v", err)
	}
	defer pc.Close()
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	gotFull := E.gated(t, E.watch, "unixdgram", sock)
	gotEgress := E.gated(t, E.watchEgress, "unixdgram", sock)
	if err := E.ld.DefaultEgress(true); err != nil {
		t.Fatal(err)
	}
	if gotFull != exitBlocked {
		t.Fatalf("control: fully watched AF_UNIX sendto under default-deny: exit %d, want %d", gotFull, exitBlocked)
	}
	if gotEgress != exitOK {
		t.Errorf("egress-only AF_UNIX sendto under default-deny: exit %d, want 0", gotEgress)
	}

	// Receiving a connected socket over SCM_RIGHTS.
	d, err := net.Dial("tcp", net.JoinHostPort(E.allowedIP, E.aport()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer d.Close()
	sf, err := d.(*net.TCPConn).File()
	if err != nil {
		t.Fatalf("socket file: %v", err)
	}
	defer sf.Close()
	got := E.fdPassRunAs(t, "egress-only-scm", sendFDOf(t, sf), E.watchEgress)
	if got == exitInconclusive {
		t.Skip("no fd exchange happened")
	}
	if got != exitOK {
		t.Errorf("egress-only socket fd receive: exit %d, want 0", got)
	}
}

// fdPassRunAs is fdPassRun with the caller's prep (how the receiver is watched
// and what it was granted).
func (e *env) fdPassRunAs(t *testing.T, name string, send func(c *net.UnixConn), prep func(uint32)) int {
	t.Helper()
	sock := filepath.Join(e.tmp, name+".sock")
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("unix listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		send(c.(*net.UnixConn))
	}()
	return e.gated(t, prep, "fdrecv", sock)
}

// The egress-only private floor: RFC 1918 and unique-local destinations are
// refused, observe posture records and lets them through, the link-local floor
// stays hard in observe, and a fully watched process is not subject to it.
func TestEgressOnlyPrivateFloorDeniesPrivateRangesAndHonoursObserve(t *testing.T) {
	for _, ip := range []string{"10.255.255.1", "172.31.255.1", "192.168.255.1"} {
		if got := E.gated(t, E.watchEgress, "udp", ip, "9"); got != exitBlocked {
			t.Errorf("egress-only sendto %s: exit %d, want %d (private floor)", ip, got, exitBlocked)
		}
	}
	if got := E.gated(t, E.watchEgress, "connect6", "fd00::1", "9"); got != exitBlocked {
		t.Errorf("egress-only connect to fd00::1: exit %d, want %d (unique-local floor)", got, exitBlocked)
	}
	// Loopback is deliberately outside the floor.
	if got := E.gated(t, E.watchEgress, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Errorf("egress-only loopback connect: exit %d, want 0", got)
	}
	// A fully watched process: private ranges are explicit policy, not a floor.
	if got := E.gated(t, E.watch, "udp", "10.255.255.1", "9"); got != exitOK {
		t.Errorf("fully watched sendto 10.255.255.1 under default allow: exit %d, want 0", got)
	}
	withObserve(t, func() {
		var pid int
		prep := func(p uint32) { pid = int(p); E.watchEgress(p) }
		if got := E.gated(t, prep, "udp", "10.255.255.1", "9"); got != exitOK {
			t.Errorf("observe: egress-only sendto a private address: exit %d, want 0 (policy deny, recorded)", got)
		}
		evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindConnect && ev.WouldDeny })
		if len(evs) == 0 {
			t.Errorf("observe: no would-deny event for the private-floor hit")
		}
		if got := E.gated(t, E.watchEgress, "udp", "169.254.169.254", "80"); got != exitBlocked {
			t.Errorf("observe: egress-only sendto link-local: exit %d, want %d (the link-local floor is hard)", got, exitBlocked)
		}
	})
}

// Self-protection still binds an egress-only process: it cannot signal or
// ptrace the daemon, and cannot call bpf().
func TestEgressOnlyProcessCannotSignalDaemonOrCallBPF(t *testing.T) {
	c, spid := sleeper(t)
	if err := E.ld.Protect(uint32(c.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unprotect(uint32(c.Process.Pid)) }()
	if got := E.gated(t, E.watchEgress, "kill", spid); got != exitBlocked {
		t.Errorf("egress-only kill of a protected pid: exit %d, want %d", got, exitBlocked)
	}
	if !alive(c) {
		t.Fatalf("the protected process died")
	}
	if got := E.gated(t, E.watchEgress, "ptrace", spid); got != exitBlocked {
		t.Errorf("egress-only ptrace of a protected pid: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watchEgress, "bpf"); got != exitBlocked {
		t.Errorf("egress-only bpf(): exit %d, want %d", got, exitBlocked)
	}
	// And the control: an unwatched process may call bpf().
	if got := E.gated(t, nil, "bpf"); got != exitOK {
		t.Errorf("unwatched bpf(): exit %d, want 0", got)
	}
}

// ---- 3. silent path deny ----------------------------------------------------

// A quiet-denied file is refused to a watched process and nothing is emitted;
// an ordinary denial on the same process does emit, so the silence is the
// quiet list's and not a broken event path.
func TestQuietDenyEmitsNoEvent(t *testing.T) {
	secret := E.dataFile(t, "quiet-secret.env", "TOKEN=x")
	if err := E.ld.QuietDenyPath(secret); err != nil {
		t.Fatalf("QuietDenyPath: %v", err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(secret) }()

	var pid int
	prep := func(p uint32) { pid = int(p); E.watch(p) }
	if got := E.gated(t, prep, "open", secret); got != exitBlocked {
		t.Fatalf("watched read of a quiet-denied file: exit %d, want %d", got, exitBlocked)
	}
	noEvents(t, pid, "quiet read")
	if got := E.gated(t, prep, "openw", secret); got != exitBlocked {
		t.Fatalf("watched write of a quiet-denied file: exit %d, want %d", got, exitBlocked)
	}
	noEvents(t, pid, "quiet write")

	// Control: the event path works - a normal protected write does emit.
	other := E.dataFile(t, "quiet-control.txt", "x")
	if got := E.gated(t, prep, "openw", other); got != exitBlocked {
		t.Fatalf("control write: exit %d, want %d", got, exitBlocked)
	}
	if evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindFileWrite }); len(evs) == 0 {
		t.Fatalf("control: an ordinary denied write emitted no event; the silence above proves nothing")
	}

	if err := E.ld.UnquietDenyPath(secret); err != nil {
		t.Fatalf("UnquietDenyPath: %v", err)
	}
	if got := E.gated(t, E.watch, "open", secret); got != exitOK {
		t.Errorf("after UnquietDenyPath: exit %d, want 0", got)
	}
}

// The deny holds through a hardlink alias and a rename (the inode half) and
// through delete-and-recreate or a file created after the rule (the path half).
func TestQuietDenyFollowsTheInodeAndThePath(t *testing.T) {
	secret := E.dataFile(t, "quiet-follow.key", "k")
	if err := E.ld.QuietDenyPath(secret); err != nil {
		t.Fatalf("QuietDenyPath: %v", err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(secret) }()

	alias := filepath.Join(E.tmp, "quiet-follow.alias")
	os.Remove(alias)
	if err := os.Link(secret, alias); err != nil {
		t.Fatalf("link: %v", err)
	}
	if got := E.gated(t, E.watch, "open", alias); got != exitBlocked {
		t.Errorf("watched read through a hardlink alias: exit %d, want %d (the seal follows the inode)", got, exitBlocked)
	}
	// Delete the original and create a new file at the same name: a new inode,
	// still off limits by path. The alias keeps the old inode, still sealed.
	if err := os.Remove(secret); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "open", secret); got != exitBlocked {
		t.Errorf("watched read of a re-created file at a quiet path: exit %d, want %d (the path half)", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "open", alias); got != exitBlocked {
		t.Errorf("watched read of the old inode after the path was re-created: exit %d, want %d", got, exitBlocked)
	}

	// A path that does not exist yet.
	later := filepath.Join(E.tmp, "quiet-later.pem")
	os.Remove(later)
	if err := E.ld.QuietDenyPath(later); err != nil {
		t.Fatalf("QuietDenyPath on a missing file: %v", err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(later) }()
	if err := os.WriteFile(later, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "open", later); got != exitBlocked {
		t.Errorf("watched read of a file created after its quiet rule: exit %d, want %d", got, exitBlocked)
	}
	// Exact path only: a sibling is not covered.
	sib := E.dataFile(t, "quiet-later.pem.pub", "x")
	if got := E.gated(t, E.watch, "open", sib); got != exitOK {
		t.Errorf("watched read of a sibling path: exit %d, want 0 (the rule is exact)", got)
	}
	// Removing the rule lifts the seal on the inode recorded at add time, even
	// though that inode is no longer at the path.
	if err := E.ld.UnquietDenyPath(secret); err != nil {
		t.Fatalf("UnquietDenyPath: %v", err)
	}
	if got := E.gated(t, E.watch, "open", alias); got != exitOK {
		t.Errorf("old inode after UnquietDenyPath: exit %d, want 0", got)
	}
}

// Hard in observe posture, and scoped to fully watched processes.
func TestQuietDenyIsHardInObserveAndLeavesOthersAlone(t *testing.T) {
	secret := E.dataFile(t, "quiet-observe.env", "x")
	if err := E.ld.QuietDenyPath(secret); err != nil {
		t.Fatalf("QuietDenyPath: %v", err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(secret) }()
	withObserve(t, func() {
		if got := E.gated(t, E.watch, "open", secret); got != exitBlocked {
			t.Errorf("observe: watched read of a quiet-denied file: exit %d, want %d (hard)", got, exitBlocked)
		}
	})
	if got := E.gated(t, nil, "open", secret); got != exitOK {
		t.Errorf("unwatched read: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watchEgress, "open", secret); got != exitOK {
		t.Errorf("egress-only read: exit %d, want 0 (files are not gated for it)", got)
	}
}

// An fd opened before the rule existed does not get around it: a read and a
// mapping through that fd are refused too.
func TestQuietDenyHoldsThroughAnFdOpenedBeforeTheRule(t *testing.T) {
	secret := E.dataFile(t, "quiet-stale-fd.env", "TOKEN=x")
	defer func() { _ = E.ld.UnquietDenyPath(secret) }()
	if got := E.gated(t, E.watch, "holdread", secret); got != exitOK {
		t.Fatalf("control: read through a held fd with no rule: exit %d, want 0", got)
	}
	sealAfterOpen := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.QuietDenyPath(secret); err != nil {
			t.Fatalf("QuietDenyPath: %v", err)
		}
	}
	var pid int
	prep := func(p uint32) { pid = int(p); sealAfterOpen(p) }
	if got := E.gated(t, prep, "holdread", secret); got != exitBlocked {
		t.Errorf("read(2) through a fd opened before the quiet rule: exit %d, want %d", got, exitBlocked)
	}
	noEvents(t, pid, "quiet read through a held fd")
	if got := E.gated(t, sealAfterOpen, "holdmmapread", secret); got != exitBlocked {
		t.Errorf("mmap through a fd opened before the quiet rule: exit %d, want %d", got, exitBlocked)
	}
	// A WRITABLE fd held from before the rule cannot truncate the file either,
	// even where the path is write-allowed, and silently.
	if err := E.ld.AllowPathWrites(E.tmp); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(E.tmp) }()
	if got := E.gated(t, prep, "holdtrunc", secret); got != exitBlocked {
		t.Errorf("ftruncate through a fd opened before the quiet rule: exit %d, want %d", got, exitBlocked)
	}
	noEvents(t, pid, "quiet ftruncate through a held fd")
	if b, err := os.ReadFile(secret); err != nil || len(b) == 0 {
		t.Errorf("the quiet-denied file was truncated (len %d, err %v)", len(b), err)
	}
}

// DenyBinary denies the exec for every process on the box, follows the inode
// through a rename, and UndenyBinary lifts it even after the file moved.
func TestDenyBinaryDeniesExecForEveryProcessAndFollowsTheInode(t *testing.T) {
	p := E.payload(t, "parity-denied-bin")
	if err := E.ld.DenyBinary(p); err != nil {
		t.Fatalf("DenyBinary: %v", err)
	}
	if got := E.gated(t, nil, "exec", p); got != exitBlocked {
		t.Errorf("UNWATCHED exec of a denied binary: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "exec", p); got != exitBlocked {
		t.Errorf("watched exec of a denied binary: exit %d, want %d", got, exitBlocked)
	}
	moved := filepath.Join(E.tmp, "parity-denied-bin.moved")
	if err := os.Rename(p, moved); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, nil, "exec", moved); got != exitBlocked {
		t.Errorf("unwatched exec after a rename: exit %d, want %d (the deny follows the inode)", got, exitBlocked)
	}
	if err := E.ld.UndenyBinary(p); err != nil {
		t.Fatalf("UndenyBinary after the file moved: %v", err)
	}
	if got := E.gated(t, nil, "exec", moved); got != exitOK {
		t.Errorf("exec after UndenyBinary: exit %d, want 0", got)
	}
}

// ---- 4. timed unlock ----------------------------------------------------------

// With stop-protect on, an unwatched root process cannot signal the daemon;
// inside an unlock window it can; when the window closes it cannot again.
func TestUnlockWindowLetsUnwatchedRootStopTheDaemon(t *testing.T) {
	c, spid := sleeper(t)
	if err := E.ld.Protect(uint32(c.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unprotect(uint32(c.Process.Pid)) }()
	if err := E.ld.SetStopProtect(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Lock(); _ = E.ld.SetStopProtect(false) }()

	if got := E.gated(t, nil, "kill", spid); got != exitBlocked {
		t.Fatalf("stop-protect on, locked: unwatched kill exit %d, want %d", got, exitBlocked)
	}
	if !alive(c) {
		t.Fatalf("the protected process died while locked")
	}
	// A window that has already run out lifts nothing.
	if err := E.ld.Unlock(50 * time.Millisecond); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if E.ld.Unlocked() {
		t.Errorf("Unlocked() still true after the window ran out")
	}
	if got := E.gated(t, nil, "kill", spid); got != exitBlocked {
		t.Fatalf("after the window expired: unwatched kill exit %d, want %d", got, exitBlocked)
	}
	// Lock closes an open window early.
	if err := E.ld.Unlock(time.Minute); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if err := E.ld.Lock(); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if got := E.gated(t, nil, "kill", spid); got != exitBlocked {
		t.Fatalf("after Lock: unwatched kill exit %d, want %d", got, exitBlocked)
	}
	if !alive(c) {
		t.Fatalf("the protected process died while locked")
	}
	// Inside the window the stop goes through.
	if err := E.ld.Unlock(30 * time.Second); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if !E.ld.Unlocked() {
		t.Errorf("Unlocked() false inside the window")
	}
	if got := E.gated(t, nil, "kill", spid); got != exitOK {
		t.Fatalf("inside the unlock window: unwatched kill exit %d, want 0", got)
	}
	_, _ = c.Process.Wait()
}

// The window never helps a watched process, full or egress-only.
func TestUnlockWindowNeverHelpsAWatchedProcess(t *testing.T) {
	c, spid := sleeper(t)
	if err := E.ld.Protect(uint32(c.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unprotect(uint32(c.Process.Pid)) }()
	if err := E.ld.SetStopProtect(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Lock(); _ = E.ld.SetStopProtect(false) }()
	if err := E.ld.Unlock(30 * time.Second); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if got := E.gated(t, E.watch, "kill", spid); got != exitBlocked {
		t.Errorf("watched kill inside the unlock window: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watchEgress, "kill", spid); got != exitBlocked {
		t.Errorf("egress-only kill inside the unlock window: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "bpf"); got != exitBlocked {
		t.Errorf("watched bpf() inside the unlock window: exit %d, want %d", got, exitBlocked)
	}
	if !alive(c) {
		t.Fatalf("the protected process died")
	}
}

// SetStopProtect(false) fully disables root-proof: no window needed.
func TestStopProtectOffLeavesUnwatchedCallersFree(t *testing.T) {
	c, spid := sleeper(t)
	if err := E.ld.Protect(uint32(c.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unprotect(uint32(c.Process.Pid)) }()
	if err := E.ld.SetStopProtect(true); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.SetStopProtect(false); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, nil, "kill", spid); got != exitOK {
		t.Fatalf("stop-protect off, locked: unwatched kill exit %d, want 0", got)
	}
	_, _ = c.Process.Wait()
}

// ---- 5. deny by name, and containment ---------------------------------------

// dnsAnswerTTL is dnsResponse with a chosen record TTL.
func dnsAnswerTTL(name string, ttl uint32, ips ...net.IP) []byte {
	b := dnsResponse(name, ips...)
	// Each answer is: 2B owner pointer, 2B type, 2B class, 4B TTL, 2B rdlen,
	// rdata. Walk them from the end of the question and patch the TTL.
	off := 12
	for b[off] != 0 {
		off += int(b[off]) + 1
	}
	off += 5
	for range ips {
		b[off+6], b[off+7], b[off+8], b[off+9] = byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl)
		rdlen := int(b[off+10])<<8 | int(b[off+11])
		off += 12 + rdlen
	}
	return b
}

// A watched process that resolves a denied name loses the answer address,
// for the record TTL clamped to 300..3600 seconds.
func TestDeniedNameAnswerBlocksItsAddress(t *testing.T) {
	const addr = "127.0.0.77"
	port := listenAt(t, addr)
	rs := resolverSock(t)
	defer rs.Close()
	ip := net.ParseIP(addr)

	if got := E.gated(t, E.watch, "connect", addr, port); got != exitOK {
		t.Fatalf("control: connect before any deny: exit %d, want 0", got)
	}
	if err := E.ld.DenyName("*.blocked.hn.test", nil); err != nil {
		t.Fatalf("DenyName: %v", err)
	}
	defer func() { _ = E.ld.UndenyName("*.blocked.hn.test"); _ = E.ld.ForgetNameDeny(ip) }()

	// An answer for a name that does NOT match denies nothing.
	got := E.dnsLearnRun(t, rs, dnsAnswerTTL("api.fine.hn.test", 60, ip), addr, port)
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitOK {
		t.Fatalf("answer for an undenied name: exit %d, want 0", got)
	}
	// The apex is not matched by the wildcard.
	if got := E.dnsLearnRun(t, rs, dnsAnswerTTL("blocked.hn.test", 60, ip), addr, port); got != exitOK {
		t.Fatalf("answer for the apex of a wildcard deny: exit %d, want 0", got)
	}
	// A tiny TTL is clamped up to the 300s floor.
	if got := E.dnsLearnRun(t, rs, dnsAnswerTTL("api.blocked.hn.test", 1, ip), addr, port); got != exitBlocked {
		t.Fatalf("connect after a denied-name answer: exit %d, want %d", got, exitBlocked)
	}
	denied, left := E.ld.NameDenied(ip)
	if !denied {
		t.Fatalf("NameDenied(%s) = false after the observer saw a denied name", addr)
	}
	if s := time.Duration(left).Seconds(); s < 290 || s > 300 {
		t.Errorf("deny lifetime for TTL 1 = %.0fs, want about 300 (the floor)", s)
	}
	// A later, separate process is blocked too: the deny is on the address.
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitBlocked {
		t.Errorf("a second watched process: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watchEgress, "connect", addr, port); got != exitBlocked {
		t.Errorf("an egress-only process: exit %d, want %d", got, exitBlocked)
	}
	// A huge TTL is clamped down to the 3600s ceiling.
	if got := E.dnsLearnRun(t, rs, dnsAnswerTTL("cdn.blocked.hn.test", 86400*30, ip), addr, port); got != exitBlocked {
		t.Fatalf("connect after a second denied-name answer: exit %d, want %d", got, exitBlocked)
	}
	if _, left := E.ld.NameDenied(ip); time.Duration(left).Seconds() < 3590 || time.Duration(left).Seconds() > 3600 {
		t.Errorf("deny lifetime for a 30-day TTL = %.0fs, want about 3600 (the ceiling)", time.Duration(left).Seconds())
	}
	// Lifting the observed entry reopens the address.
	if err := E.ld.ForgetNameDeny(ip); err != nil {
		t.Fatalf("ForgetNameDeny: %v", err)
	}
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitOK {
		t.Errorf("after ForgetNameDeny: exit %d, want 0", got)
	}
}

// A name that is both allowed and denied is denied: nothing is learned from
// its answer, so default-deny keeps the address closed.
func TestDeniedNameWinsOverAllowedName(t *testing.T) {
	const addr = "127.0.0.79"
	port := listenAt(t, addr)
	rs := resolverSock(t)
	defer rs.Close()
	ip := net.ParseIP(addr)
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	if err := E.ld.AllowName("*.both.hn.test"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DisallowName("*.both.hn.test"); _ = E.ld.ForgetIP(ip) }()

	// Control: allowed and not denied, the answer is learned.
	got := E.dnsLearnRun(t, rs, dnsResponse("ok.both.hn.test", ip), addr, port)
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitOK {
		t.Fatalf("control: allowed name not learned: exit %d, want 0", got)
	}
	if err := E.ld.ForgetIP(ip); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.DenyName("bad.both.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyName("bad.both.hn.test"); _ = E.ld.ForgetNameDeny(ip) }()
	if got := E.dnsLearnRun(t, rs, dnsResponse("bad.both.hn.test", ip), addr, port); got != exitBlocked {
		t.Fatalf("name both allowed and denied: exit %d, want %d", got, exitBlocked)
	}
	// It was not merely denied on top of a learn: drop the deny and the address
	// is still closed, because nothing was learned.
	if err := E.ld.UndenyName("bad.both.hn.test"); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.ForgetNameDeny(ip); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitBlocked {
		t.Errorf("after lifting the deny: exit %d, want %d (the denied answer must not have been learned)", got, exitBlocked)
	}
}

// A concrete denied name is resolved when it is added, so its address is
// blocked at once, and UndenyName lifts exactly that.
func TestEagerNameDenyBlocksAtOnceAndLiftsOnUndeny(t *testing.T) {
	const addr = "127.0.0.78"
	port := listenAt(t, addr)
	resolve := staticHosts(map[string]string{"eager.hn.test": addr})
	if err := E.ld.DenyName("Eager.HN.test.", resolve); err != nil {
		t.Fatalf("DenyName: %v", err)
	}
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitBlocked {
		t.Errorf("connect to an eagerly denied name's address: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, nil, "connect", addr, port); got != exitOK {
		t.Errorf("unwatched connect: exit %d, want 0", got)
	}
	// Policy deny: observe records it and lets it through.
	withObserve(t, func() {
		if got := E.gated(t, E.watch, "connect", addr, port); got != exitOK {
			t.Errorf("observe: connect to a name-denied address: exit %d, want 0", got)
		}
	})
	if err := E.ld.UndenyName("eager.hn.test"); err != nil {
		t.Fatalf("UndenyName: %v", err)
	}
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitOK {
		t.Errorf("after UndenyName: exit %d, want 0", got)
	}
}

// Containment denies the public encrypted-DNS resolvers but never an address
// the box itself resolves through, even when that address is a public resolver.
func TestContainmentNeverBlocksTheBoxResolver(t *testing.T) {
	box := net.ParseIP("1.1.1.1") // stands in for a box whose resolv.conf names a public resolver
	if err := E.ld.SetDNSContainment(true, []net.IP{box}); err != nil {
		t.Fatalf("SetDNSContainment: %v", err)
	}
	defer func() { _ = E.ld.SetDNSContainment(false, nil) }()
	if !E.ld.DNSContainment() {
		t.Fatalf("DNSContainment() false after turning it on")
	}
	if d, _ := E.ld.NameDenied(box); d {
		t.Errorf("the exempt box resolver is on the deny list")
	}
	// One plain DNS-port datagram to each: refused in-kernel for the contained
	// resolver (nothing leaves the box), let through for the exempt one.
	if got := E.gated(t, E.watch, "udp", "8.8.8.8", "53"); got != exitBlocked {
		t.Errorf("watched sendto a contained public resolver: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "udp", "1.1.1.1", "53"); got != exitOK {
		t.Errorf("watched sendto the box's own resolver: exit %d, want 0 (never blocked)", got)
	}
	if got := E.gated(t, nil, "udp", "8.8.8.8", "53"); got != exitOK {
		t.Errorf("unwatched sendto a contained resolver: exit %d, want 0", got)
	}
	// Re-running with a different exempt set rebuilds the deny set.
	if err := E.ld.SetDNSContainment(true, []net.IP{net.ParseIP("8.8.8.8")}); err != nil {
		t.Fatalf("SetDNSContainment (new exempt set): %v", err)
	}
	if got := E.gated(t, E.watch, "udp", "8.8.8.8", "53"); got != exitOK {
		t.Errorf("now-exempt resolver: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "udp", "1.1.1.1", "53"); got != exitBlocked {
		t.Errorf("no-longer-exempt resolver: exit %d, want %d", got, exitBlocked)
	}
	if err := E.ld.SetDNSContainment(false, nil); err != nil {
		t.Fatalf("SetDNSContainment(false): %v", err)
	}
	if got := E.gated(t, E.watch, "udp", "1.1.1.1", "53"); got != exitOK {
		t.Errorf("containment off: exit %d, want 0", got)
	}
}

// Containment denies DNS-over-TLS (port 853) to any address; observe posture
// records it and lets it through.
func TestContainmentDeniesDNSOverTLS(t *testing.T) {
	if got := E.gated(t, E.watch, "udp", "127.0.0.1", "853"); got != exitOK {
		t.Fatalf("control: port 853 before containment: exit %d, want 0", got)
	}
	if err := E.ld.SetDNSContainment(true, []net.IP{}); err != nil {
		t.Fatalf("SetDNSContainment: %v", err)
	}
	defer func() { _ = E.ld.SetDNSContainment(false, nil) }()
	if got := E.gated(t, E.watch, "udp", "127.0.0.1", "853"); got != exitBlocked {
		t.Errorf("watched port 853 under containment: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", "127.0.0.1", "853"); got != exitBlocked {
		t.Errorf("watched TCP connect to port 853 under containment: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "udp", "127.0.0.1", "53"); got != exitOK {
		t.Errorf("watched plain DNS port under containment: exit %d, want 0", got)
	}
	withObserve(t, func() {
		if got := E.gated(t, E.watch, "udp", "127.0.0.1", "853"); got != exitOK {
			t.Errorf("observe: port 853 under containment: exit %d, want 0", got)
		}
	})
}

// SetNameDenies replaces the set, turns containment on while it is non-empty
// and off when it empties, and reports concrete names that did not resolve.
func TestSetNameDeniesReplacesTheSetAndTogglesContainment(t *testing.T) {
	const a1, a2 = "127.0.0.81", "127.0.0.82"
	p1, p2 := listenAt(t, a1), listenAt(t, a2)
	resolve := staticHosts(map[string]string{"one.hn.test": a1, "two.hn.test": a2})
	defer func() { _, _ = E.ld.SetNameDenies(nil, resolve) }()

	unres, err := E.ld.SetNameDenies([]string{"one.hn.test", "*.wild.hn.test", "nowhere.hn.test"}, resolve)
	if err != nil {
		t.Fatalf("SetNameDenies: %v", err)
	}
	if len(unres) != 1 || unres[0] != "nowhere.hn.test" {
		t.Errorf("unresolved = %v, want [nowhere.hn.test]", unres)
	}
	if !E.ld.DNSContainment() {
		t.Errorf("containment is off with a non-empty deny set")
	}
	if got := E.gated(t, E.watch, "connect", a1, p1); got != exitBlocked {
		t.Errorf("first set, one.hn.test: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", a2, p2); got != exitOK {
		t.Errorf("first set, two.hn.test (not listed): exit %d, want 0", got)
	}
	if _, err := E.ld.SetNameDenies([]string{"two.hn.test"}, resolve); err != nil {
		t.Fatalf("SetNameDenies (replace): %v", err)
	}
	if got := E.gated(t, E.watch, "connect", a1, p1); got != exitOK {
		t.Errorf("second set, one.hn.test (dropped): exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "connect", a2, p2); got != exitBlocked {
		t.Errorf("second set, two.hn.test: exit %d, want %d", got, exitBlocked)
	}
	if got := strings.Join(E.ld.DeniedNames(), ","); got != "two.hn.test" {
		t.Errorf("DeniedNames = %q, want two.hn.test", got)
	}
	if _, err := E.ld.SetNameDenies(nil, resolve); err != nil {
		t.Fatalf("SetNameDenies (empty): %v", err)
	}
	if E.ld.DNSContainment() {
		t.Errorf("containment is still on with an empty deny set")
	}
	if got := E.gated(t, E.watch, "connect", a2, p2); got != exitOK {
		t.Errorf("empty set: exit %d, want 0", got)
	}
}

// ---- 6. approvals without a target ------------------------------------------

func treeAuth(pid uint32, kind enforcer.EventKind, ttl time.Duration) enforcer.PreAuth {
	return enforcer.PreAuth{PID: int(pid), Kind: kind, ExpiresAt: time.Now().Add(ttl)}
}

// A socket-create approval opens the family limits for the whole watched tree
// it was granted to, for a bounded time, and for no other tree.
func TestTreePreAuthOpensSocketCreateForItsTreeUntilExpiry(t *testing.T) {
	if got := E.gated(t, E.watch, "raw"); got != exitBlocked {
		t.Fatalf("control: watched raw socket exit %d, want %d", got, exitBlocked)
	}
	granted := func(ttl time.Duration, wait time.Duration) func(uint32) {
		return func(pid uint32) {
			E.watch(pid)
			if err := E.ld.PreAuthorize(treeAuth(pid, enforcer.KindSocketCreate, ttl)); err != nil {
				t.Fatalf("PreAuthorize: %v", err)
			}
			time.Sleep(wait)
		}
	}
	if got := E.gated(t, granted(time.Minute, 0), "raw"); got != exitOK {
		t.Errorf("approved tree, root: exit %d, want 0", got)
	}
	if got := E.gated(t, granted(time.Minute, 0), "forked", "raw"); got != exitOK {
		t.Errorf("approved tree, child: exit %d, want 0 (the approval covers the tree)", got)
	}
	if got := E.gated(t, granted(time.Minute, 0), "socket", "17", "3", "768"); got != exitOK {
		t.Errorf("approved tree, AF_PACKET: exit %d, want 0", got)
	}
	if got := E.gated(t, granted(100*time.Millisecond, 300*time.Millisecond), "raw"); got != exitBlocked {
		t.Errorf("after the approval expired: exit %d, want %d", got, exitBlocked)
	}
	// Another tree, while the first tree's approval is live.
	nested := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(treeAuth(pid, enforcer.KindSocketCreate, time.Minute)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
		if got := E.gated(t, E.watch, "raw"); got != exitBlocked {
			t.Errorf("a different watched tree: exit %d, want %d (not covered)", got, exitBlocked)
		}
	}
	if got := E.gated(t, nested, "raw"); got != exitOK {
		t.Errorf("approved tree after the other tree ran: exit %d, want 0", got)
	}
	// Revoked before use.
	revoked := func(pid uint32) {
		E.watch(pid)
		p := treeAuth(pid, enforcer.KindSocketCreate, time.Minute)
		if err := E.ld.PreAuthorize(p); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
		if err := E.ld.RevokePreAuth(p); err != nil {
			t.Fatalf("RevokePreAuth: %v", err)
		}
	}
	if got := E.gated(t, revoked, "raw"); got != exitBlocked {
		t.Errorf("revoked approval: exit %d, want %d", got, exitBlocked)
	}
	// An unwatched pid has no tree to approve.
	if err := E.ld.PreAuthorize(treeAuth(uint32(os.Getpid()), enforcer.KindSocketCreate, time.Minute)); err == nil {
		t.Errorf("a tree approval for an unwatched pid was accepted")
	}
}

// A ptrace approval lets the tree attach to an ordinary process, never to the
// daemon.
func TestTreePreAuthOpensPtraceButNeverTheDaemon(t *testing.T) {
	_, target := sleeper(t)
	prot, protPid := sleeper(t)
	if err := E.ld.Protect(uint32(prot.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unprotect(uint32(prot.Process.Pid)) }()

	var pid int
	plain := func(p uint32) { pid = int(p); E.watch(p) }
	if got := E.gated(t, plain, "ptrace", target); got != exitBlocked {
		t.Fatalf("watched ptrace without an approval: exit %d, want %d", got, exitBlocked)
	}
	if evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindPtrace }); len(evs) == 0 {
		t.Errorf("no ptrace event for the refused attach (the approval plane needs one)")
	}
	granted := func(p uint32) {
		E.watch(p)
		if err := E.ld.PreAuthorize(treeAuth(p, enforcer.KindPtrace, time.Minute)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, granted, "ptrace", target); got != exitOK {
		t.Errorf("approved ptrace of an ordinary process: exit %d, want 0", got)
	}
	if got := E.gated(t, granted, "forked", "ptrace", target); got != exitOK {
		t.Errorf("approved ptrace from a child: exit %d, want 0", got)
	}
	if got := E.gated(t, granted, "ptrace", protPid); got != exitBlocked {
		t.Errorf("approved tree ptracing a protected pid: exit %d, want %d (never opened)", got, exitBlocked)
	}
	// A ptrace approval is not a socket-create approval.
	if got := E.gated(t, granted, "raw"); got != exitBlocked {
		t.Errorf("ptrace approval used for a raw socket: exit %d, want %d", got, exitBlocked)
	}
}

// An fd-pass approval lets the tree receive a socket fd.
func TestTreePreAuthOpensSocketFdPass(t *testing.T) {
	conn := func() *os.File {
		d, err := net.Dial("tcp", net.JoinHostPort(E.allowedIP, E.aport()))
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		t.Cleanup(func() { d.Close() })
		sf, err := d.(*net.TCPConn).File()
		if err != nil {
			t.Fatalf("socket file: %v", err)
		}
		t.Cleanup(func() { sf.Close() })
		return sf
	}
	got := E.fdPassRunAs(t, "tree-scm-plain", sendFDOf(t, conn()), E.watch)
	if got == exitInconclusive {
		t.Skip("no fd exchange happened")
	}
	if got != exitBlocked {
		t.Fatalf("control: socket fd without an approval: exit %d, want %d", got, exitBlocked)
	}
	granted := func(p uint32) {
		E.watch(p)
		if err := E.ld.PreAuthorize(treeAuth(p, enforcer.KindFDPass, time.Minute)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.fdPassRunAs(t, "tree-scm-granted", sendFDOf(t, conn()), granted); got != exitOK {
		t.Errorf("approved socket fd receive: exit %d, want 0", got)
	}
}

// An exec approval lets the process open and run the approved binary even when
// its inode is read-sealed, and still does not let it write the binary.
func TestExecPreAuthOpensTheSealedBinaryForReadNotWrite(t *testing.T) {
	p := E.payload(t, "parity-sealed-bin")
	id := E.fileID(t, p)
	if err := E.ld.ReadDenyInode(id); err != nil {
		t.Fatalf("ReadDenyInode: %v", err)
	}
	defer func() { _ = E.ld.UnReadDenyInode(id) }()
	if got := E.gated(t, E.watch, "exec", p); got != exitBlocked {
		t.Fatalf("control: exec of a sealed, unapproved binary: exit %d, want %d", got, exitBlocked)
	}
	granted := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindExec, p, time.Minute)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, granted, "exec", p); got != exitOK {
		t.Errorf("exec-approved sealed binary: exit %d, want 0 (the approval carries the open)", got)
	}
	if got := E.gated(t, granted, "open", p); got != exitOK {
		t.Errorf("read-open of the exec-approved binary: exit %d, want 0", got)
	}
	if got := E.gated(t, granted, "openw", p); got != exitBlocked {
		t.Errorf("write-open of the exec-approved binary: exit %d, want %d (no write is implied)", got, exitBlocked)
	}
}

// ---- 7. policy replace --------------------------------------------------------

// Reset clears the programmed policy and leaves the process watched: what a
// rule allowed a moment ago is now held, by the same still-watched process.
func TestResetKeepsWatchedProcessesWatched(t *testing.T) {
	defer restoreBaseline(t)
	dir := filepath.Join(E.tmp, "reset-allowed")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.AllowPathWrites(dir); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "openw", f); got != exitOK {
		t.Fatalf("control: write in an allowed subtree: exit %d, want 0", got)
	}
	watchedThenReset := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.Reset(); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		if v, present, err := E.ld.WatchedValue(pid); err != nil || !present || v != 1 {
			t.Errorf("after Reset: WatchedValue = (%d, %v, %v), want (1, true, nil)", v, present, err)
		}
	}
	if got := E.gated(t, watchedThenReset, "openw", f); got != exitBlocked {
		t.Errorf("write after Reset: exit %d, want %d (the allow is gone and the process is still watched)", got, exitBlocked)
	}
	// Egress fell back to the unprogrammed default, which is deny, and the
	// baseline exact deny is gone with the rest of the policy.
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitBlocked {
		t.Errorf("connect after Reset: exit %d, want %d (unprogrammed default is deny)", got, exitBlocked)
	}
	// An egress-only watch survives too, with its handle and the handle's list.
	h := newHandle()
	defer func() { _ = E.ld.ClearEgressHandle(h) }()
	if err := E.ld.AllowEgressFor(h, net.ParseIP("127.0.0.1"), uint16(E.allowedPt)); err != nil {
		t.Fatal(err)
	}
	handleThenReset := func(pid uint32) {
		if err := E.ld.WatchEgressHandle(pid, h); err != nil {
			t.Fatalf("WatchEgressHandle: %v", err)
		}
		if err := E.ld.Reset(); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		if got, ok := E.ld.EgressHandleOf(pid); !ok || got != h {
			t.Errorf("after Reset: EgressHandleOf = (%d, %v), want (%d, true)", got, ok, h)
		}
	}
	if got := E.gated(t, handleThenReset, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Errorf("handle-listed connect after Reset: exit %d, want 0 (handle lists are not policy)", got)
	}
}

// Reset keeps what is not policy: a preauth grant, a DenyBinary deny, the
// quiet list, and a protected pid.
func TestResetKeepsPreauthBinaryDenyQuietListAndProtectedPids(t *testing.T) {
	defer restoreBaseline(t)
	f := E.dataFile(t, "reset-preauth.txt", "x")
	bin := E.payload(t, "reset-denied-bin")
	secret := E.dataFile(t, "reset-quiet.env", "x")
	c, spid := sleeper(t)
	if err := E.ld.Protect(uint32(c.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unprotect(uint32(c.Process.Pid)) }()
	if err := E.ld.DenyBinary(bin); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyBinary(bin) }()
	if err := E.ld.QuietDenyPath(secret); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(secret) }()
	// A policy bit on the same inodes, which Reset must drop while keeping the
	// non-policy bit beside it.
	if err := E.ld.AllowExec(E.fileID(t, bin)); err != nil {
		t.Fatal(err)
	}

	grantThenReset := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindFileWrite, f, time.Minute)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
		if err := E.ld.Reset(); err != nil {
			t.Fatalf("Reset: %v", err)
		}
	}
	if got := E.gated(t, grantThenReset, "openw", f); got != exitOK {
		t.Errorf("preauthorized write after Reset: exit %d, want 0 (grants survive)", got)
	}
	if got := E.gated(t, nil, "exec", bin); got != exitBlocked {
		t.Errorf("unwatched exec of a denied binary after Reset: exit %d, want %d", got, exitBlocked)
	}
	if v := E.ld.DumpVerdicts()[E.fileID(t, bin)]; v != 1<<2 {
		t.Errorf("denied binary's verdict after Reset = %#x, want 0x4 (deny kept, the policy allow bit dropped)", v)
	}
	if got := E.gated(t, E.watch, "open", secret); got != exitBlocked {
		t.Errorf("quiet-denied read after Reset: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "kill", spid); got != exitBlocked {
		t.Errorf("watched kill of a protected pid after Reset: exit %d, want %d", got, exitBlocked)
	}
}

// Reprogram replaces the policy: a rule in both stays, a dropped rule goes, a
// new rule arrives, and the non-policy state is untouched.
func TestReprogramDropsRemovedRulesAndKeepsCommonOnes(t *testing.T) {
	defer restoreBaseline(t)
	mk := func(name string) (dir, file string) {
		dir = filepath.Join(E.tmp, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		file = filepath.Join(dir, "f.txt")
		if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	dirA, fA := mk("reprog-a")
	dirB, fB := mk("reprog-b")
	dirC, fC := mk("reprog-c")
	binOld := E.payload(t, "reprog-old-bin")
	binNew := E.payload(t, "reprog-new-bin")
	extra := listenAt(t, "127.0.0.1")
	baseDeny := policy.EgressRule{Action: policy.Deny, Host: E.deniedIP, Port: E.deniedPort}

	gen1 := &compile.MapEntries{
		Verdicts:      map[enforcer.FileID]uint32{E.fileID(t, binOld): compile.AllowExec},
		DefaultEgress: 1, DefaultFileWrite: 2,
		FileRules: []policy.FileRule{{Action: policy.Allow, Path: dirA}, {Action: policy.Allow, Path: dirB}},
		EgressRules: []policy.EgressRule{baseDeny,
			{Action: policy.Deny, Host: "127.0.0.1", Port: mustPort(extra)}},
	}
	if _, _, err := E.ld.Reprogram(gen1, nil); err != nil {
		t.Fatalf("Reprogram gen1: %v", err)
	}
	if got := E.gated(t, E.watch, "openw", fB); got != exitOK {
		t.Fatalf("gen1: write in B: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "exec", binOld); got != exitOK {
		t.Fatalf("gen1: exec of the allowed binary: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "connect", "127.0.0.1", extra); got != exitBlocked {
		t.Fatalf("gen1: denied port: exit %d, want %d", got, exitBlocked)
	}

	gen2 := &compile.MapEntries{
		Verdicts:      map[enforcer.FileID]uint32{E.fileID(t, binNew): compile.AllowExec},
		DefaultEgress: 1, DefaultFileWrite: 2,
		FileRules:   []policy.FileRule{{Action: policy.Allow, Path: dirA}, {Action: policy.Allow, Path: dirC}},
		EgressRules: []policy.EgressRule{baseDeny},
	}
	if _, _, err := E.ld.Reprogram(gen2, nil); err != nil {
		t.Fatalf("Reprogram gen2: %v", err)
	}
	if got := E.gated(t, E.watch, "openw", fA); got != exitOK {
		t.Errorf("gen2: write in A (in both policies): exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "openw", fB); got != exitBlocked {
		t.Errorf("gen2: write in B (dropped): exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "openw", fC); got != exitOK {
		t.Errorf("gen2: write in C (new): exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "exec", binOld); got != exitBlocked {
		t.Errorf("gen2: exec of the binary the policy no longer allows: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "exec", binNew); got != exitOK {
		t.Errorf("gen2: exec of the newly allowed binary: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "connect", "127.0.0.1", extra); got != exitOK {
		t.Errorf("gen2: the port whose deny was dropped: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Errorf("gen2: the deny in both policies: exit %d, want %d", got, exitBlocked)
	}
	_ = dirB
}

// Every runtime add has a matching remove that takes effect on the next
// attempt: a writable path, an allowed exec, an allowed egress address.
func TestSingleRulesCanBeRemovedAtRuntime(t *testing.T) {
	dir := filepath.Join(E.tmp, "single-allow")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.AllowPathWrites(dir); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "openw", f); got != exitOK {
		t.Fatalf("allowed path: exit %d, want 0", got)
	}
	if err := E.ld.ForgetPath(dir); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "openw", f); got != exitBlocked {
		t.Errorf("after ForgetPath: exit %d, want %d", got, exitBlocked)
	}

	bin := E.payload(t, "single-allow-bin")
	id := E.fileID(t, bin)
	if err := E.ld.AllowExec(id); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "exec", bin); got != exitOK {
		t.Fatalf("allowed exec: exit %d, want 0", got)
	}
	if err := E.ld.UnAllowExec(id); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "exec", bin); got != exitBlocked {
		t.Errorf("after UnAllowExec: exit %d, want %d", got, exitBlocked)
	}

	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	lo := net.ParseIP(E.allowedIP)
	if err := E.ld.AllowEgress(lo, uint16(E.allowedPt)); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Fatalf("allowed egress under default-deny: exit %d, want 0", got)
	}
	if err := E.ld.ForgetEgress(lo, uint16(E.allowedPt)); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitBlocked {
		t.Errorf("after ForgetEgress: exit %d, want %d", got, exitBlocked)
	}
}

// ---- 8. start-up refusal ------------------------------------------------------

// On a kernel this suite runs on, Preflight has nothing to refuse.
func TestPreflightPassesOnAKernelTheSuiteRunsOn(t *testing.T) {
	if err := loader.Preflight(); err != nil {
		t.Fatalf("Preflight on the test kernel: %v", err)
	}
}

// ---- AF_UNIX exact-path allow, exact and subtree path rules --------------------

// unixListeners binds a datagram and a stream pathname socket under dir and
// accepts on the stream one until the test ends.
func unixListeners(t *testing.T, dgram, stream string) {
	t.Helper()
	os.Remove(dgram)
	os.Remove(stream)
	pc, err := net.ListenPacket("unixgram", dgram)
	if err != nil {
		t.Fatalf("unixgram listen: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	ln, err := net.Listen("unix", stream)
	if err != nil {
		t.Fatalf("unix listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go acceptLoop(ln)
}

// Under egress default-deny a fully watched process reaches a pathname socket
// only when that exact path is allowed: the allow opens the addressed send, the
// connect, and the write on the connected socket, and removing it closes them.
func TestUnixAllowOpensExactlyTheAllowedSocket(t *testing.T) {
	dgram := filepath.Join(E.tmp, "ua.dgram")
	stream := filepath.Join(E.tmp, "ua.stream")
	unixListeners(t, dgram, stream)
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer E.ld.DefaultEgress(true)

	if got := E.gated(t, E.watch, "unixdgram", dgram); got != exitBlocked {
		t.Fatalf("control: AF_UNIX sendto with no allow: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "unixstream", stream); got != exitBlocked {
		t.Fatalf("control: AF_UNIX connect with no allow: exit %d, want %d", got, exitBlocked)
	}
	for _, p := range []string{dgram, stream} {
		if err := E.ld.AllowUnixPath(p); err != nil {
			t.Fatalf("AllowUnixPath(%s): %v", p, err)
		}
		defer E.ld.ForgetUnixPath(p)
	}
	if got := E.gated(t, E.watch, "unixdgram", dgram); got != exitOK {
		t.Errorf("AF_UNIX sendto to an allowed path: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "unixstream", stream); got != exitOK {
		t.Errorf("AF_UNIX connect + write to an allowed path: exit %d, want 0", got)
	}
	for _, p := range []string{dgram, stream} {
		if err := E.ld.ForgetUnixPath(p); err != nil {
			t.Fatal(err)
		}
	}
	if got := E.gated(t, E.watch, "unixdgram", dgram); got != exitBlocked {
		t.Errorf("AF_UNIX sendto after the allow was removed: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "unixstream", stream); got != exitBlocked {
		t.Errorf("AF_UNIX connect after the allow was removed: exit %d, want %d", got, exitBlocked)
	}
}

// The allow is an exact path: a socket whose name extends an allowed path, and
// one whose name is a prefix of it, both stay denied.
func TestUnixAllowIsNotAPrefixMatch(t *testing.T) {
	base := filepath.Join(E.tmp, "ux.sock")
	longer := base + "2"
	shorter := base[:len(base)-1]
	for _, p := range []string{base, longer, shorter} {
		os.Remove(p)
		pc, err := net.ListenPacket("unixgram", p)
		if err != nil {
			t.Fatalf("unixgram listen %s: %v", p, err)
		}
		defer pc.Close()
	}
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer E.ld.DefaultEgress(true)
	if err := E.ld.AllowUnixPath(base); err != nil {
		t.Fatal(err)
	}
	defer E.ld.ForgetUnixPath(base)
	if got := E.gated(t, E.watch, "unixdgram", base); got != exitOK {
		t.Fatalf("control: the allowed path itself: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "unixdgram", longer); got != exitBlocked {
		t.Errorf("a socket whose name extends the allowed path: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "unixdgram", shorter); got != exitBlocked {
		t.Errorf("a socket whose name is a prefix of the allowed path: exit %d, want %d", got, exitBlocked)
	}
}

// A denied AF_UNIX send is recorded with the socket path as its target, so the
// approval plane can say which socket was refused.
func TestUnixDenyEventCarriesTheSocketPath(t *testing.T) {
	dgram := filepath.Join(E.tmp, "ue.dgram")
	stream := filepath.Join(E.tmp, "ue.stream")
	unixListeners(t, dgram, stream)
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer E.ld.DefaultEgress(true)
	var pid int
	prep := func(p uint32) { pid = int(p); E.watch(p) }
	if rc := E.gated(t, prep, "unixdgram", dgram); rc != exitBlocked {
		t.Fatalf("AF_UNIX sendto: exit %d, want %d", rc, exitBlocked)
	}
	evs := eventsFor(pid, func(ev *enforcer.Event) bool {
		return ev.Kind == enforcer.KindConnect && ev.Target == dgram
	})
	if len(evs) == 0 {
		t.Errorf("no net.connect event with target %s for pid %d", dgram, pid)
	}
}

// An exact path rule opens that one name and nothing beneath it; a subtree rule
// opens what is beneath and not the directory entry itself.
func TestExactAndSubtreePathRulesDoNotImplyEachOther(t *testing.T) {
	dir := filepath.Join(E.tmp, "pathparts")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(dir, "inside")
	if err := os.WriteFile(inside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatal(err)
	}
	defer E.ld.DefaultFileWrite(false) // the suite's baseline is write default-deny

	if err := E.ld.AllowPathWriteExact(dir); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "openw", inside); got != exitBlocked {
		t.Errorf("write beneath an EXACT rule on the directory: exit %d, want %d", got, exitBlocked)
	}
	if err := E.ld.ForgetPathExact(dir); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.AllowPathWriteExact(inside); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "openw", inside); got != exitOK {
		t.Errorf("write to a file with its own EXACT rule: exit %d, want 0", got)
	}
	if err := E.ld.ForgetPathExact(inside); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "openw", inside); got != exitBlocked {
		t.Errorf("write after the exact rule was removed: exit %d, want %d", got, exitBlocked)
	}
	if err := E.ld.AllowPathWriteSubtree(dir); err != nil {
		t.Fatal(err)
	}
	defer E.ld.ForgetPathSubtree(dir)
	if got := E.gated(t, E.watch, "openw", inside); got != exitOK {
		t.Errorf("write beneath a SUBTREE rule: exit %d, want 0", got)
	}
}
