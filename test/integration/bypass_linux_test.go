//go:build linux && integration

// Kernel-layer regressions (TESTPLAN.md). Each launches a watched workload under
// the loaded enforcer, performs the exploit, and asserts the verdict. Exit 42
// from the helper means the action was blocked by enforcement; exit 0 means it
// was allowed through. Every test is written to PASS on the fix and would FAIL
// on the pre-fix behavior.
package integration

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"time"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// staticHosts is a DNS resolver answering from a fixed table, so a host-egress
// test never touches the network (TEST-NET-2 addresses, RFC 5737).
func staticHosts(table map[string]string) func(string) ([]net.IP, error) {
	return func(host string) ([]net.IP, error) {
		if s, ok := table[host]; ok {
			return []net.IP{net.ParseIP(s)}, nil
		}
		return nil, fmt.Errorf("no such host %q", host)
	}
}

// ---- exec: inode identity + deny (C1 / A1 / H5) --------------------

func TestExecDeniedInodeWatched(t *testing.T) {
	p := E.payload(t, "quar-exec")
	if err := E.ld.DenyBinary(p); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "exec", p); got != exitBlocked {
		t.Fatalf("watched exec of denied binary: exit %d, want %d (blocked)", got, exitBlocked)
	}
}

func TestExecDeniedInodeGlobally(t *testing.T) {
	// Deny is global: even an UNwatched process may not exec the inode.
	p := E.payload(t, "quar-exec-global")
	if err := E.ld.DenyBinary(p); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, nil, "exec", p); got != exitBlocked {
		t.Fatalf("unwatched exec of denied binary: exit %d, want %d (blocked)", got, exitBlocked)
	}
}

func TestExecAllowedInode(t *testing.T) {
	// A watched process may exec an inode allowed for exec (per-kind, H5).
	p := E.payload(t, "allowed-exec")
	id := E.fileID(t, p)
	if err := E.ld.AllowExec(id); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "exec", p); got != exitOK {
		t.Fatalf("watched exec of exec-allowed inode: exit %d, want 0 (allowed)", got)
	}
}

func TestExecUnknownWatchedDeniedUnderEnforce(t *testing.T) {
	// Fail-closed: a watched process execing an un-allowed, non-denied inode
	// is denied under ENFORCE and allowed (recorded) under OBSERVE.
	p := E.payload(t, "unknown-exec")
	if got := E.gated(t, E.watch, "exec", p); got != exitBlocked {
		t.Fatalf("ENFORCE unknown watched exec: exit %d, want %d (blocked)", got, exitBlocked)
	}
	withObserve(t, func() {
		if got := E.gated(t, E.watch, "exec", p); got != exitOK {
			t.Fatalf("OBSERVE unknown watched exec: exit %d, want 0 (recorded, allowed)", got)
		}
	})
}

// ---- file_open: deny + write posture (A1 / A3 / C1) ----------------

func TestFileOpenDeniedInode(t *testing.T) {
	f := E.dataFile(t, "secret.txt", "classified")
	if err := E.ld.DenyBinary(f); err != nil { // deny == forbid open too
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "open", f); got != exitBlocked {
		t.Fatalf("watched open of denied file: exit %d, want %d", got, exitBlocked)
	}
	// Global for open as well.
	if got := E.gated(t, nil, "open", f); got != exitBlocked {
		t.Fatalf("unwatched open of denied file: exit %d, want %d", got, exitBlocked)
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

// ---- mutation hooks: the deny-alias defense (H1 / A3) ---------------

func TestDeniedInodeMutationBlocked(t *testing.T) {
	f := E.dataFile(t, "protected.bin", "payload")
	if err := E.ld.DenyBinary(f); err != nil {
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
				t.Fatalf("%s of denied inode: exit %d, want %d (blocked)", c.name, got, exitBlocked)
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

func TestEgressInfraFloorMetadataDenied(t *testing.T) {
	// The infra floor denies the cloud-metadata / link-local range for a watched
	// process even though the baseline egress default is ALLOW and no explicit
	// deny rule names this address. Reaching 169.254.169.254 is how an SSRF
	// becomes credential theft; the floor must hold under a loose default.
	if got := E.gated(t, E.watch, "connect", "169.254.169.254", "80"); got != exitBlocked {
		t.Fatalf("watched connect to metadata endpoint: exit %d, want %d (floor should deny under default-allow)", got, exitBlocked)
	}
}

func TestEgressCIDRDenied(t *testing.T) {
	// A watched connect into a denied CIDR is blocked even under the default-allow
	// baseline. 203.0.113.0/24 is TEST-NET-3 (RFC 5737), touched by no other test.
	_, n, err := net.ParseCIDR("203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := E.ld.DenyCIDR(n); err != nil {
		t.Fatalf("DenyCIDR: %v", err)
	}
	defer func() { _ = E.ld.UndenyCIDR(n) }()
	if got := E.gated(t, E.watch, "connect", "203.0.113.7", "80"); got != exitBlocked {
		t.Fatalf("connect into denied cidr: exit %d, want %d", got, exitBlocked)
	}
}

func TestEgressCIDRDenyBeatsExactAllow(t *testing.T) {
	// Deny-first across sources: an explicit exact allow inside a denied CIDR is
	// shadowed by the CIDR deny (a deny cannot be un-done by a narrower allow).
	_, n, err := net.ParseCIDR("203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := E.ld.DenyCIDR(n); err != nil {
		t.Fatalf("DenyCIDR: %v", err)
	}
	defer func() { _ = E.ld.UndenyCIDR(n) }()
	if err := E.ld.AllowEgress(net.ParseIP("203.0.113.9"), 80); err != nil {
		t.Fatalf("AllowEgress: %v", err)
	}
	if got := E.gated(t, E.watch, "connect", "203.0.113.9", "80"); got != exitBlocked {
		t.Fatalf("exact allow inside denied cidr: exit %d, want %d (deny-first)", got, exitBlocked)
	}
}

func TestEgressCIDRAllowUnderDefaultDeny(t *testing.T) {
	// The allow trie opens a range under a default-deny posture, but an exact
	// deny still wins (deny-first). Restore the default-allow baseline after.
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatalf("DefaultEgress(false): %v", err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	_, lo, err := net.ParseCIDR("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if err := E.ld.AllowCIDR(lo); err != nil {
		t.Fatalf("AllowCIDR: %v", err)
	}
	// Without this, the loopback allow outlives the test in the shared trie and
	// silently reopens loopback for every later default-deny test.
	defer func() { _ = E.ld.UnallowCIDR(lo) }()
	// Loopback is reachable because the CIDR allows it under default-deny.
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Fatalf("cidr-allowed loopback under default-deny: exit %d, want 0", got)
	}
	// The exact deny programmed in setup still blocks (deny beats cidr-allow).
	if got := E.gated(t, E.watch, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("exact-denied loopback under cidr-allow: exit %d, want %d (deny-first)", got, exitBlocked)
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

func TestIOUringOpenDeniedInode(t *testing.T) {
	// IORING_OP_OPENAT re-enters file_open: a denied inode must be denied via
	// io_uring, closing the "io_uring bypasses the file gate" gap (H1 async form).
	f := E.dataFile(t, "uring-quar.bin", "classified")
	if err := E.ld.DenyBinary(f); err != nil {
		t.Fatal(err)
	}
	got := E.gated(t, E.watch, "iouring-open", f)
	if got == exitInconclusive {
		t.Skip("io_uring unavailable on this host; hooks attached, driver could not run")
	}
	if got != exitBlocked {
		t.Fatalf("io_uring openat of denied inode: exit %d, want %d (blocked)", got, exitBlocked)
	}
}

// ---- long-path fail-closed (C1) -------------------------------------------

func TestLongPathEnforced(t *testing.T) {
	// C1: build an absolute path > 300 bytes so bpf_d_path fails (-ENAMETOOLONG).
	// Enforcement must fail CLOSED on the unresolvable path; the old code returned
	// 0 = allow on the d_path error, a total bypass of exec/file/deny for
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
	if err := E.ld.DenyBinary(pl); err != nil {
		t.Fatal(err)
	}
	// Exec of the denied payload buried at depth: DENIED (global).
	if got := E.gated(t, nil, "exec", pl); got != exitBlocked {
		t.Fatalf("exec of denied payload at %d-byte path: exit %d, want %d (blocked)", len(pl), got, exitBlocked)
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

// ---- host-egress: DNS names resolved into the maps (A2a) ------------------

// TestEgressHostRuleResolvedDenyBlocks pins that a deny rule naming a DNS name
// (not a literal IP) is actually enforced after ResolveAndProgram: the name is
// resolved and its address programmed as an exact egress_verdict deny, so a
// watched connect to it is blocked under the default-allow baseline. 198.51.100.0
// is TEST-NET-2 (RFC 5737), untouched by the TEST-NET-3 CIDR tests.
func TestEgressHostRuleResolvedDenyBlocks(t *testing.T) {
	rules := []policy.EgressRule{{Action: policy.Deny, Host: "evil.test", Port: 80}}
	unresolvable, failed, err := E.ld.ResolveAndProgram(rules, staticHosts(map[string]string{"evil.test": "198.51.100.40"}))
	if err != nil {
		t.Fatalf("ResolveAndProgram: %v", err)
	}
	if len(unresolvable) != 0 || len(failed) != 0 {
		t.Fatalf("unresolvable=%v failed=%v, want none", unresolvable, failed)
	}
	if got := E.gated(t, E.watchEgress, "connect", "198.51.100.40", "80"); got != exitBlocked {
		t.Fatalf("connect to resolved deny host: exit %d, want %d (blocked)", got, exitBlocked)
	}
}

// TestEgressHostRouteAnyPortDenyBlocks pins the port-0 path: a host rule with no
// port becomes a host-route in the CIDR trie (egress_verdict cannot mean "any
// port"), so the deny blocks the resolved address on a port the rule never named.
func TestEgressHostRouteAnyPortDenyBlocks(t *testing.T) {
	rules := []policy.EgressRule{{Action: policy.Deny, Host: "anyport.test"}} // Port 0
	if _, _, err := E.ld.ResolveAndProgram(rules, staticHosts(map[string]string{"anyport.test": "198.51.100.41"})); err != nil {
		t.Fatalf("ResolveAndProgram: %v", err)
	}
	if got := E.gated(t, E.watchEgress, "connect", "198.51.100.41", "80"); got != exitBlocked {
		t.Fatalf("connect to port-agnostic deny host: exit %d, want %d (blocked on an unnamed port)", got, exitBlocked)
	}
}

// TestEgressHostDenyBeatsHostAllowSameAddr pins deny-first for host rules at the
// kernel level: an allowed and a denied host that resolve to the SAME exact
// ip:port leave the deny in the single-valued slot (the planner orders the allow
// first, the deny last), so the connect is blocked.
func TestEgressHostDenyBeatsHostAllowSameAddr(t *testing.T) {
	rules := []policy.EgressRule{
		{Action: policy.Allow, Host: "good.test", Port: 80},
		{Action: policy.Deny, Host: "evil2.test", Port: 80},
	}
	resolve := staticHosts(map[string]string{"good.test": "198.51.100.42", "evil2.test": "198.51.100.42"})
	if _, _, err := E.ld.ResolveAndProgram(rules, resolve); err != nil {
		t.Fatalf("ResolveAndProgram: %v", err)
	}
	if got := E.gated(t, E.watchEgress, "connect", "198.51.100.42", "80"); got != exitBlocked {
		t.Fatalf("shared-address allow+deny: exit %d, want %d (deny must win)", got, exitBlocked)
	}
}

// TestEgressHostWildcardReportedNotDropped pins that a wildcard host comes back
// as unresolvable (the userspace resolver cannot enumerate it) rather than being
// silently dropped, so the caller can fail closed. A resolver that would answer
// is proof the wildcard never reached it.
func TestEgressHostWildcardReportedNotDropped(t *testing.T) {
	rules := []policy.EgressRule{{Action: policy.Allow, Host: "*.wild.test", Port: 443}}
	unresolvable, failed, err := E.ld.ResolveAndProgram(rules, staticHosts(map[string]string{"anything": "198.51.100.99"}))
	if err != nil {
		t.Fatalf("ResolveAndProgram: %v", err)
	}
	if len(failed) != 0 {
		t.Fatalf("failed=%v, want none", failed)
	}
	if len(unresolvable) != 1 || unresolvable[0].Host != "*.wild.test" {
		t.Fatalf("unresolvable=%v, want the one wildcard", unresolvable)
	}
}

// ---- containment: the learned allow set (DNS-observer seam, A2b-1) ---------

// TestEgressLearnedIPOpensAddressUnderDefaultDeny pins the containment seam:
// under a default-deny posture a watched connect is blocked until the
// destination is learned (as the DNS observer will do for an allowed name's
// answer), after which the address is reachable on any port - while an explicit
// exact deny still wins (deny-first over the learned set).
func TestEgressLearnedIPOpensAddressUnderDefaultDeny(t *testing.T) {
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatalf("DefaultEgress(false): %v", err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()

	// Not learned yet: default-deny closes even the otherwise-allowed port.
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitBlocked {
		t.Fatalf("pre-learn connect under default-deny: exit %d, want %d (blocked)", got, exitBlocked)
	}
	if err := E.ld.LearnIP(net.ParseIP(E.allowedIP)); err != nil {
		t.Fatalf("LearnIP: %v", err)
	}
	defer func() { _ = E.ld.ForgetIP(net.ParseIP(E.allowedIP)) }()
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Fatalf("post-learn connect: exit %d, want 0 (learned address reachable)", got)
	}
	// The exact deny programmed in setup still blocks its port on the SAME
	// learned address: a learned allow can never undo a deny.
	if got := E.gated(t, E.watch, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("learned-but-exact-denied port: exit %d, want %d (deny-first)", got, exitBlocked)
	}
}

// TestForgetIPReclosesAddress pins the removal path: forgetting a learned
// address re-closes it under default-deny, so TTL expiry and policy reload
// (ForgetIP / FlushLearned) actually revoke reachability.
func TestForgetIPReclosesAddress(t *testing.T) {
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatalf("DefaultEgress(false): %v", err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	ip := net.ParseIP(E.allowedIP)
	if err := E.ld.LearnIP(ip); err != nil {
		t.Fatalf("LearnIP: %v", err)
	}
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Fatalf("learned address reachable: exit %d, want 0", got)
	}
	if err := E.ld.ForgetIP(ip); err != nil {
		t.Fatalf("ForgetIP: %v", err)
	}
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitBlocked {
		t.Fatalf("after forget: exit %d, want %d (re-closed)", got, exitBlocked)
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

// ---- in-kernel DNS-response observer (A2b-2) --------------------------------

// dnsResponse crafts a minimal DNS answer for name: one question, one A/AAAA
// record per address, compression pointer for the owner names - the shape a
// real resolver sends.
func dnsResponse(name string, ips ...net.IP) []byte {
	b := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, byte(len(ips)), 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, 0, 1, 0, 1) // root, QTYPE A, QCLASS IN
	for _, ip := range ips {
		b = append(b, 0xC0, 0x0C) // owner: pointer to the question name
		if v4 := ip.To4(); v4 != nil {
			b = append(b, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			b = append(b, v4...)
		} else {
			b = append(b, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16)
			b = append(b, ip.To16()...)
		}
	}
	return b
}

// resolverSock binds the nameserver port on loopback (the observer only parses
// datagrams from source port 53). Root can bind it; a host service already on
// it skips the test rather than failing it.
func resolverSock(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:53 (host resolver in the way?): %v", err)
	}
	return pc
}

// dnsLearnRun drives one dns-connect helper pass: the watched child binds a
// UDP socket and reports its port before stopping; while it is stopped we send
// resp from src (the datagram queues on the socket); on resume the child
// receives it - the in-kernel observer parses that delivery - and then
// attempts the gated connect to ip:port.
func (e *env) dnsLearnRun(t *testing.T, src net.PacketConn, resp []byte, ip, port string) int {
	t.Helper()
	portfile := filepath.Join(e.tmp, "dnsport-"+t.Name())
	os.Remove(portfile)
	return e.gated(t, func(pid uint32) {
		e.watch(pid)
		data, err := os.ReadFile(portfile)
		if err != nil {
			t.Errorf("read portfile: %v", err)
			return
		}
		var p int
		fmt.Sscanf(string(data), "%d", &p)
		if _, err := src.WriteTo(resp, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: p}); err != nil {
			t.Errorf("send crafted response: %v", err)
		}
	}, "dns-connect", portfile, ip, port)
}

// TestDNSObserverLearnsAllowedName pins the whole Stage-2 loop in one pass:
// under default-deny, a DNS response for an ALLOWED name, received by the
// watched process itself, is parsed in-kernel and its answer address becomes
// reachable - no userspace resolver in the loop - while the exact deny on the
// same address still wins (deny-first over kernel-learned entries).
func TestDNSObserverLearnsAllowedName(t *testing.T) {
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

	resp := dnsResponse("api.hn.test", net.ParseIP("127.0.0.1"))
	got := E.dnsLearnRun(t, rs, resp, E.allowedIP, E.aport())
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitOK {
		t.Fatalf("connect after in-kernel learn: exit %d, want 0 (answer address reachable)", got)
	}
	// Deny-first: the exact deny from setup still blocks its port on the very
	// address the kernel just learned.
	if got := E.gated(t, E.watch, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("learned-but-exact-denied port: exit %d, want %d", got, exitBlocked)
	}
}

// TestDNSObserverIgnoresUnallowedName pins fail-closed learning: a response
// for a name NOT in the allow set learns nothing, and the connect stays
// blocked under default-deny.
func TestDNSObserverIgnoresUnallowedName(t *testing.T) {
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatalf("DefaultEgress(false): %v", err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	rs := resolverSock(t)
	defer rs.Close()
	defer func() { _ = E.ld.ForgetIP(net.ParseIP("127.0.0.1")) }()

	resp := dnsResponse("evil.hn.test", net.ParseIP("127.0.0.1"))
	got := E.dnsLearnRun(t, rs, resp, E.allowedIP, E.aport())
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitBlocked {
		t.Fatalf("connect after unallowed-name response: exit %d, want %d (nothing learned)", got, exitBlocked)
	}
}

// TestDNSObserverWildcardLearns pins the wildcard capability that neither the
// userspace resolve path nor any static rule can provide: "*.hn.test" matches
// a subdomain's response in-kernel, and does NOT match the apex (one-or-more
// leading labels, mirroring policy hostMatch).
func TestDNSObserverWildcardLearns(t *testing.T) {
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatalf("DefaultEgress(false): %v", err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	rs := resolverSock(t)
	defer rs.Close()

	if err := E.ld.AllowName("*.hn.test"); err != nil {
		t.Fatalf("AllowName wildcard: %v", err)
	}
	defer func() { _ = E.ld.DisallowName("*.hn.test") }()
	defer func() { _ = E.ld.ForgetIP(net.ParseIP("127.0.0.1")) }()

	resp := dnsResponse("api.hn.test", net.ParseIP("127.0.0.1"))
	got := E.dnsLearnRun(t, rs, resp, E.allowedIP, E.aport())
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitOK {
		t.Fatalf("wildcard subdomain learn: exit %d, want 0", got)
	}

	// Re-close, then prove the APEX does not match the wildcard.
	if err := E.ld.ForgetIP(net.ParseIP("127.0.0.1")); err != nil {
		t.Fatalf("ForgetIP: %v", err)
	}
	resp = dnsResponse("hn.test", net.ParseIP("127.0.0.1"))
	got = E.dnsLearnRun(t, rs, resp, E.allowedIP, E.aport())
	if got == exitInconclusive {
		t.Skip("helper never received the datagram (apex pass)")
	}
	if got != exitBlocked {
		t.Fatalf("apex under wildcard: exit %d, want %d (\"*.\" needs a leading label)", got, exitBlocked)
	}
}

// TestDNSObserverRequiresResolverPort pins the source check: the same allowed
// name, answered from an EPHEMERAL source port instead of 53, must not be
// learned - an unprivileged local forger cannot feed the learned set.
func TestDNSObserverRequiresResolverPort(t *testing.T) {
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatalf("DefaultEgress(false): %v", err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	src, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind ephemeral: %v", err)
	}
	defer src.Close()

	if err := E.ld.AllowName("api2.hn.test"); err != nil {
		t.Fatalf("AllowName: %v", err)
	}
	defer func() { _ = E.ld.DisallowName("api2.hn.test") }()
	defer func() { _ = E.ld.ForgetIP(net.ParseIP("127.0.0.1")) }()

	resp := dnsResponse("api2.hn.test", net.ParseIP("127.0.0.1"))
	got := E.dnsLearnRun(t, src, resp, E.allowedIP, E.aport())
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitBlocked {
		t.Fatalf("response from non-53 source: exit %d, want %d (not learned)", got, exitBlocked)
	}
}

// ---- TLS SNI deny -----------------------------------------------------------

// TestSNIDenyBlocksClientHello pins the name-level deepening of the egress
// layer: the connection to an allowed address opens, but a ClientHello naming
// a denied server (shared-CDN case: same address, different intent) is denied
// at sendmsg. Names NOT in the deny set pass untouched.
func TestSNIDenyBlocksClientHello(t *testing.T) {
	if err := E.ld.DenySNI("evil.sni.test"); err != nil {
		t.Fatalf("DenySNI: %v", err)
	}
	defer func() { _ = E.ld.UndenySNI("evil.sni.test") }()

	got := E.gated(t, E.watch, "sni-send", E.allowedIP, E.aport(), "evil.sni.test")
	if got == exitInconclusive {
		t.Fatal("connect was blocked; the SNI test needs the connection open")
	}
	if got != exitBlocked {
		t.Fatalf("ClientHello for denied name: exit %d, want %d (send denied)", got, exitBlocked)
	}
	// An undenied name on the same connection path passes.
	if got := E.gated(t, E.watch, "sni-send", E.allowedIP, E.aport(), "good.sni.test"); got != exitOK {
		t.Fatalf("ClientHello for undenied name: exit %d, want 0", got)
	}
}

// TestSNIDenyWildcard pins wildcard semantics on the SNI set: "*.sni.test"
// denies a subdomain's ClientHello but not the apex (one-or-more leading
// labels, mirroring policy hostMatch and the DNS observer).
func TestSNIDenyWildcard(t *testing.T) {
	if err := E.ld.DenySNI("*.wild.sni.test"); err != nil {
		t.Fatalf("DenySNI wildcard: %v", err)
	}
	defer func() { _ = E.ld.UndenySNI("*.wild.sni.test") }()

	if got := E.gated(t, E.watch, "sni-send", E.allowedIP, E.aport(), "api.wild.sni.test"); got != exitBlocked {
		t.Fatalf("subdomain under wildcard deny: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "sni-send", E.allowedIP, E.aport(), "wild.sni.test"); got != exitOK {
		t.Fatalf("apex under wildcard deny: exit %d, want 0 (\"*.\" needs a leading label)", got)
	}
}

// TestSNIDenyCaseInsensitive pins that a mixed-case ClientHello name cannot
// slip a lowercase deny rule.
func TestSNIDenyCaseInsensitive(t *testing.T) {
	if err := E.ld.DenySNI("evil2.sni.test"); err != nil {
		t.Fatalf("DenySNI: %v", err)
	}
	defer func() { _ = E.ld.UndenySNI("evil2.sni.test") }()
	if got := E.gated(t, E.watch, "sni-send", E.allowedIP, E.aport(), "EvIl2.SNI.Test"); got != exitBlocked {
		t.Fatalf("mixed-case denied name: exit %d, want %d", got, exitBlocked)
	}
}

// ---- file-write path rules (B) ----------------------------------------------

// TestFileWriteAllowedSubtree pins the end of the blanket write-deny: a
// watched process may write inside an allowed subtree, while an unlisted
// path stays denied (the unprogrammed default fails closed).
func TestFileWriteAllowedSubtree(t *testing.T) {
	inside := E.dataFile(t, "b-allowed.txt", "x")
	outDir, err := os.MkdirTemp("", "core-b-out")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(outDir)
	outside := filepath.Join(outDir, "f.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := E.ld.AllowPathWrites(E.tmp); err != nil {
		t.Fatalf("AllowPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(E.tmp) }()

	if got := E.gated(t, E.watch, "openw", inside); got != exitOK {
		t.Fatalf("write inside allowed subtree: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "openw", outside); got != exitBlocked {
		t.Fatalf("write outside allowed subtree: exit %d, want %d (default deny)", got, exitBlocked)
	}
}

// TestFileWriteDenyMoreSpecificBeatsAllow pins the longest-prefix semantics
// in the kernel LPM: a protected corner inside an allowed workspace stays
// protected (the deny /work/.git inside allow /work case).
func TestFileWriteDenyMoreSpecificBeatsAllow(t *testing.T) {
	sec := filepath.Join(E.tmp, "b-sec")
	if err := os.Mkdir(sec, 0o755); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	secret := filepath.Join(sec, "k.txt")
	if err := os.WriteFile(secret, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	sibling := E.dataFile(t, "b-sibling.txt", "x")

	if err := E.ld.AllowPathWrites(E.tmp); err != nil {
		t.Fatalf("AllowPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(E.tmp) }()
	if err := E.ld.DenyPathWrites(sec); err != nil {
		t.Fatalf("DenyPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(sec) }()

	if got := E.gated(t, E.watch, "openw", secret); got != exitBlocked {
		t.Fatalf("write in protected corner: exit %d, want %d (longest prefix wins)", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "openw", sibling); got != exitOK {
		t.Fatalf("write in allowed sibling: exit %d, want 0", got)
	}
}

// TestFileUnlinkFollowsPathRules pins that the mutation hooks (dir + dentry
// composition) follow the same path rules as writes: unlink succeeds inside
// an allowed subtree and stays denied outside it.
func TestFileUnlinkFollowsPathRules(t *testing.T) {
	victim := E.dataFile(t, "b-unlink.txt", "x")
	outDir, err := os.MkdirTemp("", "core-b-un")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(outDir)
	outside := filepath.Join(outDir, "f.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := E.ld.AllowPathWrites(E.tmp); err != nil {
		t.Fatalf("AllowPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(E.tmp) }()

	if got := E.gated(t, E.watch, "unlink", victim); got != exitOK {
		t.Fatalf("unlink inside allowed subtree: exit %d, want 0", got)
	}
	if _, err := os.Stat(victim); !os.IsNotExist(err) {
		t.Fatalf("victim still exists after allowed unlink")
	}
	if got := E.gated(t, E.watch, "unlink", outside); got != exitBlocked {
		t.Fatalf("unlink outside allowed subtree: exit %d, want %d", got, exitBlocked)
	}
}

// TestFileRenameNeedsBothEnds pins rename's two-sided check: moving within
// the allowed subtree works, moving a file OUT of it to unlisted space is
// denied (the destination name is the write).
func TestFileRenameNeedsBothEnds(t *testing.T) {
	src := E.dataFile(t, "b-ren-src.txt", "x")
	dstIn := filepath.Join(E.tmp, "b-ren-dst.txt")
	outDir, err := os.MkdirTemp("", "core-b-ren")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(outDir)
	dstOut := filepath.Join(outDir, "escaped.txt")

	if err := E.ld.AllowPathWrites(E.tmp); err != nil {
		t.Fatalf("AllowPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(E.tmp) }()

	// helper's rename restores on success, so src remains afterwards.
	if got := E.gated(t, E.watch, "rename", src, dstIn); got != exitOK {
		t.Fatalf("rename within allowed subtree: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "rename", src, dstOut); got != exitBlocked {
		t.Fatalf("rename out of allowed subtree: exit %d, want %d", got, exitBlocked)
	}
}

// TestFileWriteDefaultAllow pins the policy-driven loose posture: with the
// file-write default set to allow, an unlisted path becomes writable, and
// restoring deny re-closes it.
func TestFileWriteDefaultAllow(t *testing.T) {
	f := E.dataFile(t, "b-default.txt", "x")
	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatalf("DefaultFileWrite(true): %v", err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	if got := E.gated(t, E.watch, "openw", f); got != exitOK {
		t.Fatalf("write under default-allow: exit %d, want 0", got)
	}
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatalf("DefaultFileWrite(false): %v", err)
	}
	if got := E.gated(t, E.watch, "openw", f); got != exitBlocked {
		t.Fatalf("write after restoring default-deny: exit %d, want %d", got, exitBlocked)
	}
}

// ---- scoped/TTL approvals (preauth) -------------------------------------------

func preAuth(pid uint32, kind enforcer.EventKind, target string, ttl time.Duration) enforcer.PreAuth {
	return enforcer.PreAuth{PID: int(pid), Kind: kind, Target: target, ExpiresAt: time.Now().Add(ttl), Reason: "test"}
}

// TestPreAuthExecScopedToPidAndExpiry pins the approval primitive end to end:
// an unknown binary is held fail-closed; a preauth for THIS pid opens exactly
// one process's exec of exactly that inode; a fresh pid is not covered; and an
// expired grant no longer opens anything (the kernel compares the deadline at
// the hook, so expiry needs no sweeper).
func TestPreAuthExecScopedToPidAndExpiry(t *testing.T) {
	bin := E.payload(t, "preauth-tool")

	if got := E.gated(t, E.watch, "exec", bin); got != exitBlocked {
		t.Fatalf("unknown binary without preauth: exit %d, want %d (quarantined)", got, exitBlocked)
	}
	granted := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindExec, bin, time.Hour)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, granted, "exec", bin); got != exitOK {
		t.Fatalf("preauthorized exec: exit %d, want 0", got)
	}
	// A fresh pid is outside the grant's scope (and the grant left no
	// permanent allow behind).
	if got := E.gated(t, E.watch, "exec", bin); got != exitBlocked {
		t.Fatalf("new pid after someone else's grant: exit %d, want %d (pid-scoped)", got, exitBlocked)
	}
	// Expiry: grant 250ms, hold the helper stopped past it, then let it exec.
	expired := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindExec, bin, 250*time.Millisecond)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
		time.Sleep(450 * time.Millisecond)
	}
	if got := E.gated(t, expired, "exec", bin); got != exitBlocked {
		t.Fatalf("exec on an expired grant: exit %d, want %d", got, exitBlocked)
	}
}

// TestPreAuthEgressOpensDefaultDenyNotWrittenDeny pins the rank: a connect
// grant opens an address the DEFAULT closes, but can never override an
// explicit deny rule on the same address.
func TestPreAuthEgressOpensDefaultDenyNotWrittenDeny(t *testing.T) {
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatalf("DefaultEgress(false): %v", err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()

	grantAllowed := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindConnect, fmt.Sprintf("%s:%d", E.allowedIP, E.allowedPt), time.Hour)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, grantAllowed, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Fatalf("preauthorized connect under default-deny: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitBlocked {
		t.Fatalf("same connect, new pid, no grant: exit %d, want %d", got, exitBlocked)
	}
	// The exact deny from setup stays above any grant.
	grantDenied := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindConnect, fmt.Sprintf("%s:%d", E.deniedIP, E.deniedPort), time.Hour)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, grantDenied, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Fatalf("grant on an explicitly denied address: exit %d, want %d (deny-first)", got, exitBlocked)
	}
}

// TestPreAuthFileWriteOpensProtectedFile pins the file kind: a write grant on
// one file's inode opens it for the granted pid under the write default-deny,
// without any path rule existing.
func TestPreAuthFileWriteOpensProtectedFile(t *testing.T) {
	f := E.dataFile(t, "preauth-write.txt", "x")
	granted := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindFileWrite, f, time.Hour)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, granted, "openw", f); got != exitOK {
		t.Fatalf("preauthorized write: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "openw", f); got != exitBlocked {
		t.Fatalf("same write, new pid: exit %d, want %d", got, exitBlocked)
	}
}

// ---- SCM_RIGHTS fd passing ----------------------------------------------------

// fdPassRun drives one fdrecv helper pass: the watched child connects to our
// unix socket after SIGCONT; the goroutine accepts and sends one fd; the
// helper reports whether the fd actually arrived.
func (e *env) fdPassRun(t *testing.T, name string, send func(c *net.UnixConn)) int {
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
	return e.gated(t, e.watch, "fdrecv", sock)
}

func sendFDOf(t *testing.T, f *os.File) func(*net.UnixConn) {
	t.Helper()
	return func(c *net.UnixConn) {
		if _, _, err := c.WriteMsgUnix([]byte{'x'}, syscall.UnixRights(int(f.Fd())), nil); err != nil {
			t.Errorf("send fd: %v", err)
		}
	}
}

// TestSCMRightsSocketRefused pins the connect-gate laundering hole closed: an
// unwatched accomplice dials a destination and hands the connected socket to
// the watched process - the kernel strips the fd at file_receive, so the
// pre-connected channel never arrives.
func TestSCMRightsSocketRefused(t *testing.T) {
	d, err := net.Dial("tcp", fmt.Sprintf("%s:%d", E.allowedIP, E.allowedPt))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer d.Close()
	sf, err := d.(*net.TCPConn).File()
	if err != nil {
		t.Fatalf("socket file: %v", err)
	}
	defer sf.Close()

	got := E.fdPassRun(t, "scm-sock", sendFDOf(t, sf))
	if got == exitInconclusive {
		t.Skip("no fd exchange happened")
	}
	if got != exitBlocked {
		t.Fatalf("received a connected socket: exit %d, want %d (stripped)", got, exitBlocked)
	}
}

// TestSCMRightsWriteFdFollowsPathRules pins that a passed WRITE fd is judged
// by the same path rules as file_open - allowed subtree arrives, protected
// space is stripped - while a read-only fd passes like reads everywhere.
func TestSCMRightsWriteFdFollowsPathRules(t *testing.T) {
	if err := E.ld.AllowPathWrites(E.tmp); err != nil {
		t.Fatalf("AllowPathWrites: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(E.tmp) }()

	inside, err := os.OpenFile(E.dataFile(t, "scm-in.txt", "x"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close()
	if got := E.fdPassRun(t, "scm-win", sendFDOf(t, inside)); got != exitOK {
		t.Fatalf("write fd inside allowed subtree: exit %d, want 0", got)
	}

	outDir, err := os.MkdirTemp("", "core-scm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(outDir)
	outPath := filepath.Join(outDir, "f.txt")
	if err := os.WriteFile(outPath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside, err := os.OpenFile(outPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer outside.Close()
	if got := E.fdPassRun(t, "scm-wout", sendFDOf(t, outside)); got != exitBlocked {
		t.Fatalf("write fd outside allowed subtree: exit %d, want %d (stripped)", got, exitBlocked)
	}

	ro, err := os.Open(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if got := E.fdPassRun(t, "scm-ro", sendFDOf(t, ro)); got != exitOK {
		t.Fatalf("read-only fd: exit %d, want 0 (reads are not gated)", got)
	}
}

// ---- quarantined egress (verdict 3) -------------------------------------------

// TestQuarantineEgressHeldUntilPreauth pins the fix for the quarantine
// inversion: an egress quarantine compiles to kernel verdict 3 - held, NOT
// allow. Under the fixture's egress default-ALLOW the quarantined address must
// still block (quarantine outranks every allow source), and a scoped TTL
// grant for the acting pid is the one thing that opens it. A fresh pid
// without a grant stays blocked.
func TestQuarantineEgressHeldUntilPreauth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go acceptLoop(ln)
	_, ps, _ := net.SplitHostPort(ln.Addr().String())
	port := mustPort(ps)
	ip := net.ParseIP("127.0.0.1")

	if err := E.ld.QuarantineEgress(ip, uint16(port)); err != nil {
		t.Fatalf("QuarantineEgress: %v", err)
	}
	defer func() { _ = E.ld.ForgetEgress(ip, uint16(port)) }()

	if got := E.gated(t, E.watch, "connect", "127.0.0.1", fmtInt(port)); got != exitBlocked {
		t.Fatalf("quarantined connect under default-allow: exit %d, want %d (held)", got, exitBlocked)
	}
	granted := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindConnect, fmt.Sprintf("127.0.0.1:%d", port), time.Hour)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, granted, "connect", "127.0.0.1", fmtInt(port)); got != exitOK {
		t.Fatalf("preauthorized connect to quarantined address: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "connect", "127.0.0.1", fmtInt(port)); got != exitBlocked {
		t.Fatalf("same connect, new pid, no grant: exit %d, want %d", got, exitBlocked)
	}
}

// TestQuarantineCIDRHeldAndDenyStillAbsolute pins the CIDR form and the rank
// boundary in the deny trie: a quarantined range blocks under default-allow
// and opens for a granted pid, while a narrower written deny inside the range
// stays absolute - longest prefix picks the deny, and no grant opens it.
func TestQuarantineCIDRHeldAndDenyStillAbsolute(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.7.1:0")
	if err != nil {
		t.Skipf("cannot bind loopback alias 127.0.7.1: %v", err)
	}
	defer ln.Close()
	go acceptLoop(ln)
	_, ps, _ := net.SplitHostPort(ln.Addr().String())
	port := mustPort(ps)

	_, qn, _ := net.ParseCIDR("127.0.7.0/24")
	if err := E.ld.QuarantineCIDR(qn); err != nil {
		t.Fatalf("QuarantineCIDR: %v", err)
	}
	defer func() { _ = E.ld.UndenyCIDR(qn) }()

	if got := E.gated(t, E.watch, "connect", "127.0.7.1", fmtInt(port)); got != exitBlocked {
		t.Fatalf("quarantined range under default-allow: exit %d, want %d (held)", got, exitBlocked)
	}
	granted := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindConnect, fmt.Sprintf("127.0.7.1:%d", port), time.Hour)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, granted, "connect", "127.0.7.1", fmtInt(port)); got != exitOK {
		t.Fatalf("preauthorized connect into quarantined range: exit %d, want 0", got)
	}

	// A narrower deny inside the quarantined range: longest prefix makes it
	// absolute, so the same grant shape must NOT open it.
	_, dn, _ := net.ParseCIDR("127.0.7.1/32")
	if err := E.ld.DenyCIDR(dn); err != nil {
		t.Fatalf("DenyCIDR: %v", err)
	}
	defer func() { _ = E.ld.UndenyCIDR(dn) }()
	if got := E.gated(t, granted, "connect", "127.0.7.1", fmtInt(port)); got != exitBlocked {
		t.Fatalf("grant against a written deny inside the range: exit %d, want %d (deny is absolute)", got, exitBlocked)
	}
}
