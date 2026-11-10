//go:build linux && integration

// Kernel-layer regressions (TESTPLAN.md). Each launches a watched workload under
// the loaded enforcer, performs the exploit, and asserts the verdict. Exit 42
// from the helper means the action was blocked by enforcement; exit 0 means it
// was allowed through. Every test is written to PASS on the fix and would FAIL
// on the pre-fix behavior.
package integration

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// ---- exec: inode identity + quarantine (C1 / A1 / H5) --------------------

func TestExecQuarantineDeniedWatched(t *testing.T) {
	p := E.payload(t, "quar-exec")
	if err := E.ld.QuarantineBinary(p); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "exec", p); got != exitBlocked {
		t.Fatalf("watched exec of quarantined binary: exit %d, want %d (blocked)", got, exitBlocked)
	}
}

func TestExecQuarantineDeniedGlobally(t *testing.T) {
	// Quarantine is global: even an UNwatched process may not exec the inode.
	p := E.payload(t, "quar-exec-global")
	if err := E.ld.QuarantineBinary(p); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, nil, "exec", p); got != exitBlocked {
		t.Fatalf("unwatched exec of quarantined binary: exit %d, want %d (blocked)", got, exitBlocked)
	}
}

func TestExecTrustedInodeAllowed(t *testing.T) {
	// A watched process may exec an inode trusted for exec (per-kind trust, H5).
	p := E.payload(t, "trusted-exec")
	id := E.fileID(t, p)
	if err := E.ld.TrustExec(id); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "exec", p); got != exitOK {
		t.Fatalf("watched exec of exec-trusted inode: exit %d, want 0 (allowed)", got)
	}
}

func TestExecUntrustedWatchedDeniedUnderEnforce(t *testing.T) {
	// Fail-closed: a watched process execing an un-trusted, non-quarantined inode
	// is denied under ENFORCE and allowed (recorded) under OBSERVE.
	p := E.payload(t, "untrusted-exec")
	if got := E.gated(t, E.watch, "exec", p); got != exitBlocked {
		t.Fatalf("ENFORCE untrusted watched exec: exit %d, want %d (blocked)", got, exitBlocked)
	}
	withObserve(t, func() {
		if got := E.gated(t, E.watch, "exec", p); got != exitOK {
			t.Fatalf("OBSERVE untrusted watched exec: exit %d, want 0 (recorded, allowed)", got)
		}
	})
}

// ---- file_open: quarantine + write posture (A1 / A3 / C1) ----------------

func TestFileOpenQuarantineDenied(t *testing.T) {
	f := E.dataFile(t, "secret.txt", "classified")
	if err := E.ld.QuarantineBinary(f); err != nil { // quarantine == forbid open too
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "open", f); got != exitBlocked {
		t.Fatalf("watched open of quarantined file: exit %d, want %d", got, exitBlocked)
	}
	// Global for open as well.
	if got := E.gated(t, nil, "open", f); got != exitBlocked {
		t.Fatalf("unwatched open of quarantined file: exit %d, want %d", got, exitBlocked)
	}
}

func TestWatchedWritePosture(t *testing.T) {
	f := E.dataFile(t, "writable.txt", "data")
	if got := E.gated(t, E.watch, "openw", f); got != exitBlocked {
		t.Fatalf("ENFORCE watched write: exit %d, want %d (blocked)", got, exitBlocked)
	}
	withObserve(t, func() {
		if got := E.gated(t, E.watch, "openw", f); got != exitOK {
			t.Fatalf("OBSERVE watched write: exit %d, want 0 (recorded)", got)
		}
	})
}

// ---- mutation hooks: the quarantine-alias defense (H1 / A3) ---------------

func TestQuarantineMutationDenied(t *testing.T) {
	f := E.dataFile(t, "protected.bin", "payload")
	if err := E.ld.QuarantineBinary(f); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
	}{
		{"hardlink", []string{"link", f, f + ".alias"}},
		{"rename", []string{"rename", f, f + ".moved"}},
		{"truncate", []string{"truncate", f}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := E.gated(t, E.watch, c.args...); got != exitBlocked {
				t.Fatalf("%s of quarantined inode: exit %d, want %d (blocked)", c.name, got, exitBlocked)
			}
		})
	}
}

// ---- egress (H2 / NAT64 / v4-mapped) -------------------------------------

func TestConnectEgress(t *testing.T) {
	if got := E.gated(t, E.watch, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("watched connect to denied host: exit %d, want %d (blocked)", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Fatalf("watched connect to allowed host: exit %d, want 0 (allowed)", got)
	}
}

func TestEgressOnlyGated(t *testing.T) {
	// An egress-only pid (network governance, file/exec untouched) must still be
	// gated on connect AND on the connectionless sendmsg path (H2).
	if got := E.gated(t, E.watchEgress, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("egress-only connect denied: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watchEgress, "udp", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("egress-only UDP sendto denied: exit %d, want %d", got, exitBlocked)
	}
}

func TestUDPSendmsgFullWatched(t *testing.T) {
	if got := E.gated(t, E.watch, "udp", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("watched UDP sendto to denied host: exit %d, want %d", got, exitBlocked)
	}
}

func TestV4MappedNormalized(t *testing.T) {
	// L2: ::ffff:127.0.0.1 must be normalized to the v4 deny and blocked.
	target := "::ffff:" + E.deniedIP
	if got := E.gated(t, E.watch, "connect6", target, E.dport()); got != exitBlocked {
		t.Fatalf("v4-mapped IPv6 connect: exit %d, want %d (normalized + blocked)", got, exitBlocked)
	}
}

func TestNAT64FormDenied(t *testing.T) {
	// The loader auto-programs the 64:ff9b::/96 form of each v4 deny. Connecting
	// to that form must be EPERM (blocked), not ENETUNREACH (allowed-through).
	v4 := net.ParseIP(E.deniedIP).To4()
	nat64 := net.IP(append([]byte{0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0}, v4...))
	if got := E.gated(t, E.watch, "connect6", nat64.String(), E.dport()); got != exitBlocked {
		t.Fatalf("NAT64-form connect: exit %d, want %d (blocked by auto-programmed v6 key)", got, exitBlocked)
	}
}

// ---- socket_create (H4) ---------------------------------------------------

func TestRawSocketDenied(t *testing.T) {
	if got := E.gated(t, E.watch, "raw"); got != exitBlocked {
		t.Fatalf("watched raw socket: exit %d, want %d (denied)", got, exitBlocked)
	}
}

// ---- watch-set lifecycle (C2 / C3) ---------------------------------------

func TestThreadExitKeepsWatch(t *testing.T) {
	// C2: a non-leader thread exit must NOT unwatch the process. After the thread
	// exits, the denied connect is still blocked.
	if got := E.gated(t, E.watch, "thread-connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("after thread exit, denied connect: exit %d, want %d (still watched)", got, exitBlocked)
	}
}

func TestDoubleForkStaysWatched(t *testing.T) {
	// C3: a double-forked, reparented grandchild inherits the watch at fork time,
	// so its denied connect is still blocked.
	if got := E.gated(t, E.watch, "dblfork-connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("reparented grandchild denied connect: exit %d, want %d (watch propagated)", got, exitBlocked)
	}
}

// ---- self-protection (task_kill) -----------------------------------------

func TestWatchedCannotKillProtected(t *testing.T) {
	// Spawn a dedicated protected sleeper; a watched agent must not be able to
	// signal it. (Never target the test process itself.)
	sleeper := exec.Command("sleep", "30")
	if err := sleeper.Start(); err != nil {
		t.Skipf("cannot start sleeper: %v", err)
	}
	defer sleeper.Process.Kill()
	if err := E.ld.Protect(uint32(sleeper.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	spid := fmtInt(sleeper.Process.Pid)
	if got := E.gated(t, E.watch, "kill", spid); got != exitBlocked {
		t.Fatalf("watched kill of protected pid: exit %d, want %d (denied)", got, exitBlocked)
	}
	// The sleeper must still be alive (the signal was blocked).
	if err := sleeper.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("protected sleeper died despite the block: %v", err)
	}
}

// ---- io_uring (A2 / H1) ---------------------------------------------------

func TestIOUringEgressDenied(t *testing.T) {
	// IORING_OP_CONNECT re-enters socket_connect: a denied host must be denied on
	// the async path too, not just the syscall path. Raw io_uring, no liburing.
	got := E.gated(t, E.watch, "iouring-connect", E.deniedIP, E.dport())
	if got == exitInconclusive {
		t.Skip("io_uring unavailable on this host (io_uring_disabled); hooks attached, driver could not run")
	}
	if got != exitBlocked {
		t.Fatalf("io_uring connect to denied host: exit %d, want %d (blocked)", got, exitBlocked)
	}
}

func TestIOUringOpenQuarantineDenied(t *testing.T) {
	// IORING_OP_OPENAT re-enters file_open: a quarantined inode must be denied via
	// io_uring, closing the "io_uring bypasses the file gate" gap (H1 async form).
	f := E.dataFile(t, "uring-quar.bin", "classified")
	if err := E.ld.QuarantineBinary(f); err != nil {
		t.Fatal(err)
	}
	got := E.gated(t, E.watch, "iouring-open", f)
	if got == exitInconclusive {
		t.Skip("io_uring unavailable on this host; hooks attached, driver could not run")
	}
	if got != exitBlocked {
		t.Fatalf("io_uring openat of quarantined inode: exit %d, want %d (blocked)", got, exitBlocked)
	}
}

// ---- long-path fail-closed (C1) -------------------------------------------

func TestLongPathEnforced(t *testing.T) {
	// C1: build an absolute path > 300 bytes so bpf_d_path fails (-ENAMETOOLONG).
	// Enforcement must fail CLOSED on the unresolvable path; the old code returned
	// 0 = allow on the d_path error, a total bypass of exec/file/quarantine for
	// anything buried deep enough.
	deep := E.tmp
	const comp = "d234567890123456789012345678901234567890123456789" // 49 chars
	for len(deep) < 320 {
		deep = filepath.Join(deep, comp)
	}
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Skipf("cannot build deep dir (len %d): %v", len(deep), err)
	}
	data, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Skipf("no /bin/true to copy: %v", err)
	}
	pl := filepath.Join(deep, "payload")
	if err := os.WriteFile(pl, data, 0o755); err != nil {
		t.Fatalf("write deep payload: %v", err)
	}
	if len(pl) < 300 {
		t.Skipf("deep path only %d bytes, need >= 300", len(pl))
	}
	if err := E.ld.QuarantineBinary(pl); err != nil {
		t.Fatal(err)
	}
	// Exec of the quarantined payload buried at depth: DENIED (global).
	if got := E.gated(t, nil, "exec", pl); got != exitBlocked {
		t.Fatalf("exec of quarantined payload at %d-byte path: exit %d, want %d (blocked)", len(pl), got, exitBlocked)
	}
	// Open-for-write at depth under watch: DENIED (fail-closed on the long path).
	df := filepath.Join(deep, "writable")
	if err := os.WriteFile(df, []byte("x"), 0o644); err != nil {
		t.Fatalf("write deep data file: %v", err)
	}
	if got := E.gated(t, E.watch, "openw", df); got != exitBlocked {
		t.Fatalf("watched write at %d-byte path: exit %d, want %d (blocked)", len(df), got, exitBlocked)
	}
}

// ---- netlink restriction (H4, net side) -----------------------------------

func TestNetlinkRestricted(t *testing.T) {
	// H4: a watched pid may not open the nf_tables netlink surface (the common LPE
	// route via unprivileged userns), but ordinary NETLINK_ROUTE stays allowed.
	// Netlink accepts both SOCK_DGRAM and SOCK_RAW; probe the protocol allowlist
	// with SOCK_DGRAM so the separate SOCK_RAW blanket deny (TestRawNetlinkDenied)
	// does not mask it.
	const netlinkNetfilter = "12" // NETLINK_NETFILTER
	if got := E.gated(t, E.watch, "netlink", netlinkNetfilter, "dgram"); got != exitBlocked {
		t.Fatalf("watched NETLINK_NETFILTER socket: exit %d, want %d (denied)", got, exitBlocked)
	}
	const netlinkRoute = "0" // NETLINK_ROUTE
	if got := E.gated(t, E.watch, "netlink", netlinkRoute, "dgram"); got != exitOK {
		t.Fatalf("watched NETLINK_ROUTE socket: exit %d, want 0 (allowed)", got)
	}
}

// TestRtnetlinkRawAllowed proves the SOCK_RAW deny is scoped to the IP families:
// rtnetlink (NETLINK_ROUTE) over SOCK_RAW - the path iproute2 and glibc
// getaddrinfo take - is allowed for a watched pid, while the nf_tables LPE
// surface (NETLINK_NETFILTER) stays denied even over SOCK_RAW. Together with
// TestRawSocketDenied (raw IP still denied) this pins the scoped guard.
func TestRtnetlinkRawAllowed(t *testing.T) {
	const netlinkRoute = "0" // NETLINK_ROUTE, SOCK_RAW
	if got := E.gated(t, E.watch, "netlink", netlinkRoute, "raw"); got != exitOK {
		t.Fatalf("watched NETLINK_ROUTE/SOCK_RAW socket: exit %d, want 0 (allowed)", got)
	}
	const netlinkNetfilter = "12" // NETLINK_NETFILTER, SOCK_RAW — still the LPE surface
	if got := E.gated(t, E.watch, "netlink", netlinkNetfilter, "raw"); got != exitBlocked {
		t.Fatalf("watched NETLINK_NETFILTER/SOCK_RAW socket: exit %d, want %d (denied)", got, exitBlocked)
	}
}

// ---- helpers --------------------------------------------------------------

func withObserve(t *testing.T, fn func()) {
	t.Helper()
	if err := E.ld.SetObserveMode(true); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := E.ld.SetObserveMode(false); err != nil {
			t.Fatalf("restoring ENFORCE: %v", err)
		}
	}()
	fn()
}
