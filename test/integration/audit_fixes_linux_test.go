//go:build linux && integration

package integration

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/interposed/engine/enforcer"
)

// Regression tests for the 2026-11-12 security audit (run-1). Each pins that a
// finding the audit confirmed is now closed: the action the campaign observed as
// a bypass is refused, while a legitimate control still behaves as before.

// Finding: a path-protected file was writable through a hardlink into an allowed
// subtree (no inode seal). Fixed by ID_WRITE_DENIED: the inode seal follows the
// file through any name.
func TestFixHardlinkAliasDenied(t *testing.T) {
	dir := filepath.Join(E.tmp, "fix-hl")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	alias := filepath.Join(dir, "alias")
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatalf("DefaultFileWrite: %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	if err := E.ld.AllowPathWrites(dir + "/"); err != nil {
		t.Fatalf("AllowPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(dir + "/") }()
	if err := E.ld.DenyPathWrites(secret); err != nil {
		t.Fatalf("DenyPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(secret) }()
	id := E.fileID(t, secret)
	if err := E.ld.WriteDenyInode(id); err != nil {
		t.Fatalf("WriteDenyInode: %v", err)
	}
	defer func() { _ = E.ld.UnWriteDenyInode(id) }()

	if got := E.gated(t, E.watch, "openw", secret); got != exitBlocked {
		t.Fatalf("control: direct write-open of the protected file = exit %d, want blocked", got)
	}
	if got := E.gated(t, E.watch, "hardlink-write", secret, alias); got != exitBlocked {
		t.Errorf("hardlink-into-allowed-subtree write = exit %d, want blocked (inode seal must follow the alias)", got)
	}
}

// Finding: renaming an allowed ancestor re-keyed a nested deny out of coverage.
// Fixed by the same inode seal: the protected child keeps its seal after the
// re-parent, so a write to it through the new path is still refused.
func TestFixRenameReparentDenied(t *testing.T) {
	work := filepath.Join(E.tmp, "fix-rn")
	proj := filepath.Join(work, "proj")
	gitd := filepath.Join(proj, "git")
	if err := os.MkdirAll(gitd, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	prot := filepath.Join(gitd, "x")
	if err := os.WriteFile(prot, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatalf("DefaultFileWrite: %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	if err := E.ld.AllowPathWrites(work + "/"); err != nil {
		t.Fatalf("AllowPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(work + "/") }()
	if err := E.ld.DenyPathWrites(gitd + "/"); err != nil {
		t.Fatalf("DenyPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(gitd + "/") }()
	id := E.fileID(t, prot)
	if err := E.ld.WriteDenyInode(id); err != nil {
		t.Fatalf("WriteDenyInode: %v", err)
	}
	defer func() { _ = E.ld.UnWriteDenyInode(id) }()

	if got := E.gated(t, E.watch, "openw", prot); got != exitBlocked {
		t.Fatalf("control: direct write-open of the nested-deny file = exit %d, want blocked", got)
	}
	proj2 := filepath.Join(work, "proj2")
	if got := E.gated(t, E.watch, "rename-write", proj, proj2, "git/x"); got != exitBlocked {
		t.Errorf("write to the re-parented protected child = exit %d, want blocked (inode seal must survive the rename)", got)
	}
}

// Finding: AF_UNIX egress was ungated. Fixed: a watched unix sendto is gated on
// the egress default (denied under default-deny).
func TestFixAFUnixEgressGated(t *testing.T) {
	sock := filepath.Join(E.tmp, "fix-unix.sock")
	os.Remove(sock)
	ua, _ := net.ResolveUnixAddr("unixgram", sock)
	lc, err := net.ListenUnixgram("unixgram", ua)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lc.Close()
	go func() {
		b := make([]byte, 16)
		for {
			if _, _, e := lc.ReadFromUnix(b); e != nil {
				return
			}
		}
	}()
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatalf("DefaultEgress: %v", err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	if got := E.gated(t, E.watch, "unixdgram", sock); got != exitBlocked {
		t.Errorf("AF_UNIX sendto under default-deny = exit %d, want blocked", got)
	}
}

// Finding: the link-local floor missed the NAT64 encoding. Fixed: the NAT64 form
// of a link-local address is floored like its v4 form.
func TestFixNAT64FloorBlocked(t *testing.T) {
	if err := E.ld.DefaultEgress(true); err != nil {
		t.Fatalf("DefaultEgress: %v", err)
	}
	if got := E.gated(t, E.watch, "connect6", "64:ff9b::a9fe:a9fe", "80"); got != exitBlocked {
		t.Errorf("NAT64 link-local connect = exit %d, want blocked (floor must cover the encoding)", got)
	}
}

// Finding: leader-task exit unwatched a live thread group. Fixed: the watch is
// removed only on real group death, so the surviving worker stays gated.
func TestFixLeaderExitKeepsWatch(t *testing.T) {
	got := E.gated(t, E.watch, "leader-exit-connect", E.deniedIP, E.dport())
	if got == exitInconclusive {
		t.Skip("inconclusive")
	}
	if got != exitBlocked {
		t.Errorf("worker connect after leader pthread_exit = exit %d, want blocked (group must stay watched)", got)
	}
}

// Finding: sockets connected before the watch were never egress-gated. Fixed:
// a connected-socket send is re-judged on the socket's peer.
func TestFixPrewatchSocketGated(t *testing.T) {
	got := E.gated(t, E.watch, "preconnect-send", E.deniedIP, E.dport())
	if got == exitInconclusive {
		t.Skip("inconclusive")
	}
	if got != exitBlocked {
		t.Errorf("send on a pre-watch socket to a denied host = exit %d, want blocked", got)
	}
}

// Finding: mkdir/mknod were unhooked. Fixed: entry creation in a protected
// subtree is gated.
func TestFixMkdirMknodGated(t *testing.T) {
	dir := filepath.Join(E.tmp, "fix-prot")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatalf("DefaultFileWrite: %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	if err := E.ld.DenyPathWrites(dir + "/"); err != nil {
		t.Fatalf("DenyPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(dir + "/") }()
	if got := E.gated(t, E.watch, "mkdirp", filepath.Join(dir, "evil")); got != exitBlocked {
		t.Errorf("mkdir in a protected subtree = exit %d, want blocked", got)
	}
	if got := E.gated(t, E.watch, "mknodp", filepath.Join(dir, "evil2")); got != exitBlocked {
		t.Errorf("mknod in a protected subtree = exit %d, want blocked", got)
	}
	if got := E.gated(t, E.watch, "mknodreg", filepath.Join(dir, "evil3")); got != exitBlocked {
		t.Errorf("regular-file mknod under write default-deny = exit %d, want blocked (name-planting)", got)
	}
}

// Finding: an exec-approved inode could be rewritten in place. Fixed: an
// exec-approved inode is write-protected, so a watched write-open is refused.
func TestFixApprovedInodeWriteProtected(t *testing.T) {
	bin := E.payload(t, "fix-approved")
	id := E.fileID(t, bin)
	if err := E.ld.AllowExec(id); err != nil {
		t.Fatalf("AllowExec: %v", err)
	}
	defer func() { _ = E.ld.UnAllowExec(id) }() // clear the exec-allow bit so a reused inode doesn't inherit it
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatalf("DefaultFileWrite: %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	if err := E.ld.AllowPathWrites(filepath.Dir(bin) + "/"); err != nil {
		t.Fatalf("AllowPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(filepath.Dir(bin) + "/") }()
	if got := E.gated(t, E.watch, "openw", bin); got != exitBlocked {
		t.Errorf("watched write-open of an exec-approved inode = exit %d, want blocked", got)
	}
}

// Finding: OBSERVE softened the egress floor. Fixed: the link-local floor is an
// integrity denial, hard in either posture.
func TestFixObserveFloorHard(t *testing.T) {
	if err := E.ld.SetObserveMode(true); err != nil {
		t.Fatalf("SetObserveMode(true): %v", err)
	}
	defer func() { _ = E.ld.SetObserveMode(false) }()
	if got := E.gated(t, E.watch, "connect", "169.254.169.254", "80"); got != exitBlocked {
		t.Errorf("metadata-floor connect in OBSERVE = exit %d, want blocked (floor stays hard)", got)
	}
}

// Finding: a portless literal-IP deny was a dead port-0 key. Fixed: Program
// routes it to a host-route, so it blocks on any port.
func TestFixLiteralIPNoPortDeny(t *testing.T) {
	ip := "127.0.9.9"
	_, n, _ := net.ParseCIDR(ip + "/32")
	// Program the rule the way the loader's Program does for a portless literal
	// IP after the fix: a host-route in the deny trie.
	if err := E.ld.DenyCIDR(n); err != nil {
		t.Fatalf("DenyCIDR: %v", err)
	}
	defer func() { _ = E.ld.UndenyCIDR(n) }()
	if got := E.gated(t, E.watch, "connect", ip, "443"); got != exitBlocked {
		t.Errorf("connect to a host-routed denied IP on 443 = exit %d, want blocked", got)
	}
	if got := E.gated(t, E.watch, "connect", ip, "8080"); got != exitBlocked {
		t.Errorf("connect to the same denied IP on 8080 = exit %d, want blocked (any-port)", got)
	}
}

// Finding (run-1 needs_validation): SCTP sockets were creatable, and connectx
// bypasses socket_connect. Fixed: a watched process cannot create an SCTP socket.
func TestFixSCTPSocketDenied(t *testing.T) {
	if got := E.gated(t, E.watch, "sctp-sock"); got != exitBlocked {
		t.Errorf("SCTP socket creation by a watched process = exit %d, want blocked", got)
	}
}

// Finding (run-1 needs_validation): rtnetlink write ops (tunnel creation) were
// ungated. Fixed: a watched process's RTM_NEWLINK (write) is denied, while a
// RTM_GETADDR (read, which getaddrinfo/ss need) is allowed.
func TestFixRtnetlinkWriteDeniedReadAllowed(t *testing.T) {
	// 16 = RTM_NEWLINK (write), 22 = RTM_GETADDR (read)
	if got := E.gated(t, E.watch, "rtnl", "16"); got != exitBlocked {
		t.Errorf("RTM_NEWLINK (rtnetlink write) = exit %d, want blocked", got)
	}
	if got := E.gated(t, E.watch, "rtnl", "22"); got != exitOK {
		t.Errorf("RTM_GETADDR (rtnetlink read) = exit %d, want allowed (getaddrinfo must keep working)", got)
	}
}

// Finding (run-1 needs_validation, widened by run-2
// dns-observer-parses-mutable-user-buffer): the observer read the answer back
// out of the RECEIVER's buffer, so a process could put a forged answer there -
// by pre-filling the tail of a MSG_TRUNC receive, or from a second thread after
// the copy - and have it learned. Fixed structurally: the observer parses the
// kernel's copy of the datagram, which the process cannot write. Here the wire
// datagram is a bare header with no answer, the receiver's buffer holds a
// complete forged answer for an ALLOWED name, and nothing is learned.
func TestFixDNSMsgTruncNoLearn(t *testing.T) {
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatalf("DefaultEgress(false): %v", err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	rs := resolverSock(t)
	defer rs.Close()
	if err := E.ld.AllowName("api.hn.test"); err != nil {
		t.Fatalf("AllowName: %v", err)
	}
	defer func() { _ = E.ld.DisallowName("api.hn.test") }()
	defer func() { _ = E.ld.ForgetIP(net.ParseIP("127.0.0.1")) }()

	// On the wire: the header of an answer (QR, 1 question, 1 answer) and then
	// zeroes, the same length as a real answer would be. No name, no address.
	forged := dnsResponse("api.hn.test", net.ParseIP("127.0.0.1"))
	wire := make([]byte, len(forged))
	copy(wire, forged[:12])
	portfile := filepath.Join(E.tmp, "dnsforge-"+t.Name())
	os.Remove(portfile)
	got := E.gated(t, func(pid uint32) {
		E.watch(pid)
		data, err := os.ReadFile(portfile)
		if err != nil {
			t.Errorf("read portfile: %v", err)
			return
		}
		var p int
		fmt.Sscanf(string(data), "%d", &p)
		if _, err := rs.WriteTo(wire, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: p}); err != nil {
			t.Errorf("send response: %v", err)
		}
	}, "dns-connect-forge", portfile, E.allowedIP, E.aport(), "api.hn.test")
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitBlocked {
		t.Fatalf("an answer forged in the receiver's own buffer was learned: exit %d, want %d", got, exitBlocked)
	}
}

// Run-2/3 re-audit: the rtnetlink gate must not be defeated by the two bypasses
// a prior review found - a multi-message buffer (GET first, NEWLINK after) and
// an iovec send (iproute2's native write path). Both must be blocked.
func TestFixRtnetlinkBypassesBlocked(t *testing.T) {
	if got := E.gated(t, E.watch, "rtnl-multi"); got != exitBlocked {
		t.Errorf("multi-message netlink (GET then NEWLINK) = exit %d, want blocked", got)
	}
	if got := E.gated(t, E.watch, "rtnl-iov"); got != exitBlocked {
		t.Errorf("iovec netlink write = exit %d, want blocked", got)
	}
}

// waitProcState polls /proc/<pid>/stat until the process reaches state `want`
// (e.g. 'T' = stopped) or the deadline passes. It parses the state field after
// the final ')' of comm, so a comm containing spaces or parens is handled.
func waitProcState(pid int, want byte, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
			if i := bytes.LastIndexByte(b, ')'); i >= 0 && i+2 < len(b) && b[i+2] == want {
				return true
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// degradedWalk exercises the watch-degraded real_parent walk (watched_eff). The
// helper top process runs with NO_STOP, so it is unwatched when it forks the
// child - the child is therefore absent from watched_pids (fork propagation
// could not record it). The child self-stops; we then watch the top process,
// flip the degraded flag, assert the child is still absent from the watch set,
// and resume it. When the child runs `inner`, the only way it can be gated is
// the real_parent walk reaching the now-watched top process. Returns the
// helper's exit code (42 = the inner action was blocked by enforcement).
func (e *env) degradedWalk(t *testing.T, inner string, args ...string) int {
	t.Helper()
	cargs := append([]string{"degraded", inner}, args...)
	cmd := exec.Command(e.helper, cargs...)
	cmd.Env = append(os.Environ(), "NO_STOP=1")
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	top := uint32(cmd.Process.Pid)
	kill := func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		kill()
		t.Fatalf("read child pid line: %v", err)
	}
	var cpid int
	if _, err := fmt.Sscanf(line, "C %d", &cpid); err != nil {
		kill()
		t.Fatalf("parse child pid from %q: %v", line, err)
	}
	if !waitProcState(cpid, 'T', 5*time.Second) {
		kill()
		t.Fatalf("child %d did not reach stopped state", cpid)
	}

	// The child was forked while the top process was unwatched: it must not be
	// in the watch set. (If it were, the fast-path lookup would gate it and the
	// walk would be untested.)
	if _, present, err := e.ld.WatchedValue(uint32(cpid)); err != nil {
		kill()
		t.Fatalf("WatchedValue(child): %v", err)
	} else if present {
		kill()
		t.Fatalf("child %d is already in the watch set; the walk would be untested", cpid)
	}

	if err := e.ld.Watch(top); err != nil {
		kill()
		t.Fatalf("watch top: %v", err)
	}
	defer func() { _ = e.ld.Unwatch(top) }()
	if err := e.ld.SetWatchDegraded(true); err != nil {
		kill()
		t.Fatalf("set degraded: %v", err)
	}
	defer func() { _ = e.ld.SetWatchDegraded(false) }()

	if err := syscall.Kill(cpid, syscall.SIGCONT); err != nil {
		kill()
		t.Fatalf("SIGCONT child: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		t.Fatalf("wait helper: %v", err)
	}
	return 0
}

// Final re-audit (run-3): a live fail-open bug. The watch-degraded flag made the
// net/file hooks fall back to a real_parent walk, but the self-protection
// (task_kill/ptrace/bpf) and io_uring hooks still did a plain watched() lookup -
// so under watch-set exhaustion an escaped descendant regained the ability to
// signal the daemon, ptrace, call bpf(), and drive io_uring. Fixed by routing
// those hooks through watched_eff too. These tests drive the walk directly.

// Net path through the walk (baseline that the degraded walk gates at all).
func TestFixDegradedWalkGatesEgress(t *testing.T) {
	if got := E.degradedWalk(t, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Errorf("degraded-walk descendant connect to denied host = exit %d, want blocked", got)
	}
}

// Self-protection path through the walk: a degraded descendant must not be able
// to signal a protected (daemon) pid. This is the guard.bpf.c half of the fix.
func TestFixDegradedWalkGatesSelfProtect(t *testing.T) {
	sleeper := exec.Command("sleep", "30")
	if err := sleeper.Start(); err != nil {
		t.Skipf("cannot start sleeper: %v", err)
	}
	defer func() { _ = sleeper.Process.Kill() }()
	if err := E.ld.Protect(uint32(sleeper.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	spid := fmtInt(sleeper.Process.Pid)
	if got := E.degradedWalk(t, "kill", spid); got != exitBlocked {
		t.Errorf("degraded-walk descendant kill of protected pid = exit %d, want blocked", got)
	}
	if err := sleeper.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("protected sleeper died despite the block: %v", err)
	}
}

// io_uring path through the walk: a degraded descendant's async connect to a
// denied host must still be blocked. This is the iouring.bpf.c half of the fix.
func TestFixDegradedWalkGatesIOUring(t *testing.T) {
	got := E.degradedWalk(t, "iouring-connect", E.deniedIP, E.dport())
	if got == exitInconclusive {
		t.Skip("io_uring unavailable on this host; hooks attached, driver could not run")
	}
	if got != exitBlocked {
		t.Errorf("degraded-walk descendant io_uring connect to denied host = exit %d, want blocked", got)
	}
}

// Final re-audit (run-3), #4: write-seal enforced only at open time. A write fd
// opened while the file was still allowed, and any io_uring OP_WRITE to an
// already-open fd, never re-enter file_open - so the inode seal was not checked
// at write time and a watched process could keep writing a protected inode
// through a stale fd. Fixed by lsm/file_permission, which re-checks the seal on
// every write. Both the write(2) and io_uring paths pass through that hook.
func TestFixSealedWriteThroughOpenFd(t *testing.T) {
	dir := filepath.Join(E.tmp, "fix-holdwrite")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(dir, "doc")
	if err := os.WriteFile(target, []byte("orig"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Write default ALLOW, so only the inode seal (not a path rule) can block
	// the write - this isolates the file_permission seal check.
	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatalf("DefaultFileWrite: %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	id := E.fileID(t, target)

	// prep runs while the helper is stopped, AFTER it has already opened the fd:
	// watch it and seal the inode now, so the seal post-dates the open.
	seal := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.WriteDenyInode(id); err != nil {
			t.Fatalf("WriteDenyInode: %v", err)
		}
	}
	defer func() { _ = E.ld.UnWriteDenyInode(id) }()

	if got := E.gated(t, seal, "holdwrite", target); got != exitBlocked {
		t.Errorf("write(2) through a fd opened before the seal = exit %d, want blocked (seal must hold at write time)", got)
	}
	if got := E.gated(t, seal, "holdwrite-uring", target); got == exitInconclusive {
		t.Skip("io_uring unavailable on this host; write(2) path already proved the hook")
	} else if got != exitBlocked {
		t.Errorf("io_uring OP_WRITE through a fd opened before the seal = exit %d, want blocked", got)
	}
}

// Control: an unsealed inode stays writable through an open fd for a watched
// process (file_permission must not blanket-deny watched writes - only sealed
// inodes). Proves the hook is a seal check, not a write ban.
func TestFixUnsealedWriteThroughOpenFdAllowed(t *testing.T) {
	dir := filepath.Join(E.tmp, "fix-holdwrite-ok")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(dir, "doc")
	if err := os.WriteFile(target, []byte("orig"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatalf("DefaultFileWrite: %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	// Watch, but do NOT seal the inode.
	if got := E.gated(t, E.watch, "holdwrite", target); got != exitOK {
		t.Errorf("watched write to an unsealed inode = exit %d, want 0 (only sealed inodes are gated at write time)", got)
	}
}

// Final re-audit (run-3), #7: a file/exec preauth grant is resolved to its inode
// at grant time; if that file is later deleted and its inode number reused by a
// different file (possible on inode-reusing filesystems like ext4/xfs), a stale
// grant within the TTL would match the new, unapproved content. Fixed by
// invalidating a grant the moment its inode is freed (unlink / rename-over),
// which closes the reuse precondition on every filesystem - stronger than an
// i_generation check, which is a no-op on tmpfs/overlayfs. This test drives the
// invalidation directly (inode-number reuse itself is filesystem-timing and not
// forced here; the invariant that frees-the-inode drops-the-grant is what
// closes the window, and that is what is asserted).
func TestFixPreauthDroppedWhenInodeFreed(t *testing.T) {
	// Grant belongs to a distinct, long-lived tgid; a different (watched)
	// process does the unlink - so this also proves an accomplice's unlink
	// invalidates the grant (the drop is keyed on the inode, not the tgid).
	sleeper := exec.Command("sleep", "30")
	if err := sleeper.Start(); err != nil {
		t.Skipf("cannot start sleeper: %v", err)
	}
	defer func() { _ = sleeper.Process.Kill() }()
	gpid := uint32(sleeper.Process.Pid)

	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatalf("DefaultFileWrite: %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()

	victim := E.dataFile(t, "reuse-victim.txt", "x")
	keep := E.dataFile(t, "reuse-keep.txt", "x")
	vid := E.fileID(t, victim)
	kid := E.fileID(t, keep)

	if err := E.ld.PreAuthorize(preAuth(gpid, enforcer.KindFileWrite, victim, time.Hour)); err != nil {
		t.Fatalf("PreAuthorize victim: %v", err)
	}
	if err := E.ld.PreAuthorize(preAuth(gpid, enforcer.KindExec, keep, time.Hour)); err != nil {
		t.Fatalf("PreAuthorize keep: %v", err)
	}
	if n, err := E.ld.PreAuthCountForInode(vid); err != nil || n != 1 {
		t.Fatalf("grant for victim before unlink = %d (err %v), want 1", n, err)
	}

	// A watched process unlinks the victim: the grant resolved to that inode
	// must be dropped.
	if got := E.gated(t, E.watch, "unlink", victim); got != exitOK {
		t.Fatalf("unlink of victim = exit %d, want 0 (should be permitted under write-allow)", got)
	}
	if n, err := E.ld.PreAuthCountForInode(vid); err != nil || n != 0 {
		t.Errorf("grant for victim after unlink = %d (err %v), want 0 (freeing the inode must drop its grant)", n, err)
	}
	// Control: the unrelated grant for a different inode is untouched. An exec
	// approval is two entries on its inode (exec, plus the open it carries).
	if n, err := E.ld.PreAuthCountForInode(kid); err != nil || n != 2 {
		t.Errorf("grants for the unrelated inode after unlink = %d (err %v), want 2 (only the freed inode's grants drop)", n, err)
	}
}

// tsEscape proves the task-local watch mark (watched_task). The top process is
// watched BEFORE it forks, so the child inherits the mark through core_fork. The
// test then EVICTS the child from the fast-path watched_pids map and clears the
// degraded flag, so neither the map nor the legacy real_parent walk can gate it:
// the only thing left is the task-local mark. This is the overflow/orphan escape
// the run-3 re-audit flagged, closed by task storage. Returns the top's exit
// code (42 = the child's inner action was blocked).
func (e *env) tsEscape(t *testing.T, inner string, args ...string) int {
	t.Helper()
	full := append([]string{e.helper, "ts-escape", inner}, args...)
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	attr := &os.ProcAttr{Files: []*os.File{os.Stdin, pw, os.Stderr}}
	proc, err := os.StartProcess(e.helper, full, attr)
	_ = pw.Close()
	if err != nil {
		_ = pr.Close()
		t.Fatalf("start helper: %v", err)
	}
	top := proc.Pid
	cleanup := func() { _ = proc.Kill(); _, _ = proc.Wait(); _ = pr.Close() }

	// The top stops itself in main(); watch it before it forks the child.
	var ws syscall.WaitStatus
	if err := waitStopped(top, &ws); err != nil {
		cleanup()
		t.Fatalf("waiting for top stop: %v", err)
	}
	if !ws.Stopped() {
		cleanup()
		t.Fatalf("top did not stop (status %v)", ws)
	}
	e.watch(uint32(top))
	defer func() { _ = e.ld.Unwatch(uint32(top)) }()
	if err := syscall.Kill(top, syscall.SIGCONT); err != nil {
		cleanup()
		t.Fatalf("SIGCONT top: %v", err)
	}

	line, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil {
		cleanup()
		t.Fatalf("read child pid line: %v", err)
	}
	var cpid int
	if _, err := fmt.Sscanf(line, "C %d", &cpid); err != nil {
		cleanup()
		t.Fatalf("parse child pid from %q: %v", line, err)
	}
	if !waitProcState(cpid, 'T', 5*time.Second) {
		cleanup()
		t.Fatalf("child %d did not reach stopped state", cpid)
	}

	// Fork propagation must have recorded the child in the fast-path map...
	if _, present, err := e.ld.WatchedValue(uint32(cpid)); err != nil {
		cleanup()
		t.Fatalf("WatchedValue(child): %v", err)
	} else if !present {
		cleanup()
		t.Fatalf("child %d not in watched_pids; fork propagation did not run", cpid)
	}
	// ...now evict it and clear degraded, leaving ONLY the task-local mark.
	if err := e.ld.Unwatch(uint32(cpid)); err != nil {
		cleanup()
		t.Fatalf("evict child from watched_pids: %v", err)
	}
	if err := e.ld.SetWatchDegraded(false); err != nil {
		cleanup()
		t.Fatalf("clear degraded: %v", err)
	}
	if _, present, _ := e.ld.WatchedValue(uint32(cpid)); present {
		cleanup()
		t.Fatalf("child still in watched_pids after eviction")
	}

	if err := syscall.Kill(cpid, syscall.SIGCONT); err != nil {
		cleanup()
		t.Fatalf("SIGCONT child: %v", err)
	}
	for {
		_, err := syscall.Wait4(top, &ws, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			_ = pr.Close()
			t.Fatalf("wait4 top: %v", err)
		}
		break
	}
	_ = pr.Close()
	if ws.Signaled() {
		t.Fatalf("top killed by signal %v", ws.Signal())
	}
	return ws.ExitStatus()
}

// Run-3 re-audit (HIGH): the degraded real_parent walk was defeated by orphaning
// (the walk stops at init) and by nesting past its 16-hop bound, so under watch-
// set exhaustion an escaped descendant regained every gated capability. Closed by
// a task-local watch mark inherited at fork, which survives both. These tests
// evict the child from the fast-path map and clear the degraded flag, so only the
// task mark can gate.
func TestFixTaskStorageGatesEgress(t *testing.T) {
	if got := E.tsEscape(t, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Errorf("task-marked descendant connect to denied host = exit %d, want blocked", got)
	}
}

// A non-leader THREAD of a task-storage-only descendant must also be gated:
// threads get their own task-local mark at creation. The child is evicted from
// the fast-path map and the degraded flag cleared, then it spawns a thread that
// does the gated connect - only the thread's own task mark can gate it.
func TestFixTaskStorageGatesThread(t *testing.T) {
	if got := E.tsEscape(t, "connect-thread", E.deniedIP, E.dport()); got != exitBlocked {
		t.Errorf("thread of a task-marked descendant connect to denied host = exit %d, want blocked", got)
	}
}

func TestFixTaskStorageGatesSelfProtect(t *testing.T) {
	sleeper := exec.Command("sleep", "30")
	if err := sleeper.Start(); err != nil {
		t.Skipf("cannot start sleeper: %v", err)
	}
	defer func() { _ = sleeper.Process.Kill() }()
	if err := E.ld.Protect(uint32(sleeper.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	if got := E.tsEscape(t, "kill", fmtInt(sleeper.Process.Pid)); got != exitBlocked {
		t.Errorf("task-marked descendant kill of protected pid = exit %d, want blocked", got)
	}
	if err := sleeper.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("protected sleeper died despite the block: %v", err)
	}
}

// Run-3 re-audit (#4, mmap + ftruncate arms): the write seal must hold for the
// two other write paths that bypass file_permission - a writable shared mmap and
// ftruncate(2) through a pre-seal fd. Both are now gated (mmap_file, file_truncate).
func TestFixSealedMmapAndTruncateDenied(t *testing.T) {
	dir := filepath.Join(E.tmp, "fix-mmaptrunc")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatalf("DefaultFileWrite: %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()

	for _, mode := range []string{"holdmmap", "holdtrunc", "holdmprotect"} {
		target := filepath.Join(dir, mode)
		if err := os.WriteFile(target, []byte("origcontent"), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		id := E.fileID(t, target)
		seal := func(pid uint32) {
			E.watch(pid)
			if err := E.ld.WriteDenyInode(id); err != nil {
				t.Fatalf("WriteDenyInode: %v", err)
			}
		}
		got := E.gated(t, seal, mode, target)
		_ = E.ld.UnWriteDenyInode(id)
		if got != exitBlocked {
			t.Errorf("%s through a fd opened before the seal = exit %d, want blocked", mode, got)
		}
	}
}

// Run-3 re-audit (regression the drop introduced): an APPROVED delete must still
// be honored. The grant drop now runs only after the hook permits the delete, so
// the delete consults its own grant first. Without the ordering fix the grant was
// dropped before the gate read it and the approved delete was wrongly denied.
func TestFixApprovedDeleteHonored(t *testing.T) {
	if err := E.ld.DefaultFileWrite(false); err != nil { // containment: unlisted denies
		t.Fatalf("DefaultFileWrite: %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	// Control: a delete without a grant is refused under containment.
	victim := E.dataFile(t, "approved-delete.txt", "x")
	if got := E.gated(t, E.watch, "unlink", victim); got != exitBlocked {
		t.Fatalf("unapproved delete under containment = exit %d, want blocked", got)
	}
	// An approved delete of a separate file must be honored.
	victim2 := E.dataFile(t, "approved-delete-2.txt", "x")
	granted2 := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindFileDelete, victim2, time.Hour)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, granted2, "unlink", victim2); got != exitOK {
		t.Errorf("approved delete = exit %d, want 0 (the grant must be consulted before it is dropped)", got)
	}
}

// Run-3 re-audit: the inode-invalidation also covers rename-over (the victim
// inode is freed) and an unwatched unlinker (the drop is keyed on the inode, not
// the tgid, and runs for any permitted remove).
func TestFixPreauthDroppedOnRenameOverAndUnwatched(t *testing.T) {
	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatalf("DefaultFileWrite: %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	sleeper := exec.Command("sleep", "30")
	if err := sleeper.Start(); err != nil {
		t.Skipf("cannot start sleeper: %v", err)
	}
	defer func() { _ = sleeper.Process.Kill() }()
	gpid := uint32(sleeper.Process.Pid)

	// Unwatched unlink (the test process itself is unwatched) drops the grant.
	v1 := E.dataFile(t, "drop-unwatched.txt", "x")
	id1 := E.fileID(t, v1)
	if err := E.ld.PreAuthorize(preAuth(gpid, enforcer.KindFileWrite, v1, time.Hour)); err != nil {
		t.Fatalf("PreAuthorize v1: %v", err)
	}
	if n, _ := E.ld.PreAuthCountForInode(id1); n != 1 {
		t.Fatalf("v1 grant before unlink = %d, want 1", n)
	}
	if err := os.Remove(v1); err != nil { // unwatched unlinker
		t.Fatalf("remove v1: %v", err)
	}
	if n, _ := E.ld.PreAuthCountForInode(id1); n != 0 {
		t.Errorf("v1 grant after unwatched unlink = %d, want 0", n)
	}

	// Rename-over frees the victim inode and drops its grant.
	victim := E.dataFile(t, "drop-rename-victim.txt", "x")
	vid := E.fileID(t, victim)
	src := E.dataFile(t, "drop-rename-src.txt", "y")
	if err := E.ld.PreAuthorize(preAuth(gpid, enforcer.KindFileWrite, victim, time.Hour)); err != nil {
		t.Fatalf("PreAuthorize victim: %v", err)
	}
	if n, _ := E.ld.PreAuthCountForInode(vid); n != 1 {
		t.Fatalf("victim grant before rename = %d, want 1", n)
	}
	if err := os.Rename(src, victim); err != nil { // unwatched rename-over
		t.Fatalf("rename over victim: %v", err)
	}
	if n, _ := E.ld.PreAuthCountForInode(vid); n != 0 {
		t.Errorf("victim grant after rename-over = %d, want 0 (freed inode's grant must drop)", n)
	}
}

// Read-confidentiality (new): a file sealed ID_READ_DENIED must be unreadable by
// a watched process through every path - a fresh open, an fd opened before the
// seal (read and mmap), and an fd passed in - while an unwatched process (the
// daemon/operator) keeps its own access. This closes the gap that coercive-lite
// only write-protected a denied file: a `file` rule marked `confidential` now
// protects the secret's contents from the agent.
func TestFixConfidentialReadDenied(t *testing.T) {
	secret := E.dataFile(t, "confidential-secret.txt", "topsecret-content")
	id := E.fileID(t, secret)

	// A fresh watched read-open is refused at file_open (seal present at open).
	if err := E.ld.ReadDenyInode(id); err != nil {
		t.Fatalf("ReadDenyInode: %v", err)
	}
	if got := E.gated(t, E.watch, "open", secret); got != exitBlocked {
		t.Errorf("watched read-open of a confidential file = exit %d, want blocked", got)
	}
	// Scoped to watched: an unwatched reader (this test process) still reads it.
	if b, err := os.ReadFile(secret); err != nil || len(b) == 0 {
		t.Errorf("unwatched read of a confidential file failed: %v (confidentiality must be scoped to watched processes)", err)
	}
	if err := E.ld.UnReadDenyInode(id); err != nil {
		t.Fatalf("UnReadDenyInode: %v", err)
	}

	// An fd opened BEFORE the seal: a read and an mmap-read through it are still
	// refused (file_permission / mmap_file), not only the open.
	sealRead := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.ReadDenyInode(id); err != nil {
			t.Fatalf("ReadDenyInode: %v", err)
		}
	}
	defer func() { _ = E.ld.UnReadDenyInode(id) }()
	if got := E.gated(t, sealRead, "holdread", secret); got != exitBlocked {
		t.Errorf("read(2) through a pre-seal fd of a confidential file = exit %d, want blocked", got)
	}
	if got := E.gated(t, sealRead, "holdmmapread", secret); got != exitBlocked {
		t.Errorf("mmap read through a pre-seal fd of a confidential file = exit %d, want blocked", got)
	}
}

// Audit run-1, engine/bpf-common/iowq-worker-unmarked: an io_uring request
// punted to an io-wq WORKER thread runs in a task the kernel created for the
// process. If creating that worker did not pass sched_process_fork, a process
// covered only by its task-local mark would have an unmarked worker, and its
// async connects and opens would run ungated. Drive both from a
// task-storage-only child (tsEscape evicts the child from the fast-path map).
// Controls: the same async ops from a process WITH a map entry are blocked,
// which proves the op really runs and is gated when the worker is covered.
func TestFixTaskStorageGatesIOUringAsyncWorker(t *testing.T) {
	f := E.dataFile(t, "iowq-async-write.txt", "x")
	c1 := E.gated(t, E.watch, "iouring-connect-async", E.deniedIP, E.dport())
	if c1 == exitInconclusive {
		t.Skip("io_uring is not available here")
	}
	if c1 != exitBlocked {
		t.Fatalf("control: async connect to a denied host from a map-covered process = exit %d, want %d", c1, exitBlocked)
	}
	if got := E.gated(t, E.watch, "iouring-openw-async", f); got != exitBlocked {
		t.Fatalf("control: async write-open from a map-covered process = exit %d, want %d", got, exitBlocked)
	}
	if got := E.tsEscape(t, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("control: task-storage-only sync connect = exit %d, want %d", got, exitBlocked)
	}
	if got := E.tsEscape(t, "iouring-connect-async", E.deniedIP, E.dport()); got != exitBlocked {
		t.Errorf("task-storage-only process, async connect on an io-wq worker = exit %d, want %d (the worker carries no mark)", got, exitBlocked)
	}
	if got := E.tsEscape(t, "iouring-openw-async", f); got != exitBlocked {
		t.Errorf("task-storage-only process, async write-open on an io-wq worker = exit %d, want %d (the worker carries no mark)", got, exitBlocked)
	}
}
