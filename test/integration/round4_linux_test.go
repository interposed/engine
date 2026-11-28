//go:build linux && integration

// Kernel tests for security audit run 3.
package integration

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/loader"
	"github.com/interposed/engine/policy"
)

// ---- subtree-path-deny-shed-by-rename-or-link ---------------------------------

// A directory write-deny with NO inode seal on anything beneath it cannot be
// shed by renaming an ancestor, renaming the directory, exchanging it, moving
// another tree onto its name, bind-mounting it elsewhere, or (under write
// default-allow) hardlinking a file out of it.
func TestSubtreeDenyIsNotShedByRenameExchangeMountOrLink(t *testing.T) {
	work := mkdir(t, "work")
	git := mkdir(t, "work/proj/.git/hooks")
	hook := filepath.Join(git, "pre-commit")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	other := mkdir(t, "work/other")
	proj := filepath.Join(work, "proj")
	denied := filepath.Join(proj, ".git")
	if err := E.ld.AllowPathWrites(work); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(work) }()
	if err := E.ld.DenyPathWrites(denied); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(denied) }()
	if v := verdictOf(t, hook); v != 0 {
		t.Fatalf("the test wants NO inode seal on the protected file, verdict %#x", v)
	}
	if got := E.gated(t, E.watch, "openw", hook); got != exitBlocked {
		t.Fatalf("control: write under the denied subtree: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "openw", filepath.Join(other, "f")); got == exitBlocked {
		// (creating it would be "create"; openw of a missing file is just ENOENT)
		t.Fatalf("control: the allowed part of the tree is blocked")
	}
	p2 := filepath.Join(work, "p2")
	var pid int
	prep := func(p uint32) { pid = int(p); E.watch(p) }
	if got := E.gated(t, prep, "rename-write", proj, p2, ".git/hooks/pre-commit"); got != exitBlocked {
		t.Errorf("rename an ancestor of the denied subtree, then write: exit %d, want %d", got, exitBlocked)
	}
	if _, err := os.Stat(hook); err != nil {
		t.Errorf("the ancestor was moved: %v", err)
		_ = os.Rename(p2, proj)
	}
	if evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Target == proj }); len(evs) == 0 {
		t.Errorf("no event naming the guarded ancestor %s", proj)
	}
	for _, act := range [][]string{
		{"rename", denied, filepath.Join(proj, "git2")}, // the protected directory itself
		{"rename-exchange", proj, other},                // exchange an ancestor
		{"rename-exchange", other, proj},                // exchange, named the other way round
		{"rename", other, proj},                         // move another tree onto the ancestor's name
		{"mount-bind", proj, other},                     // the same move by mount
	} {
		if got := E.gated(t, E.watch, act...); got != exitBlocked {
			t.Errorf("%v: exit %d, want %d", act, got, exitBlocked)
		}
	}
	// A sibling that guards nothing still moves freely.
	if got := E.gated(t, E.watch, "rename", other, filepath.Join(work, "other2")); got != exitOK {
		t.Errorf("rename of an unrelated sibling: exit %d, want 0", got)
	}
	// Under write default-ALLOW a hardlink out of the denied subtree must not
	// make the file writable under its new name.
	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatal(err)
	}
	got := E.gated(t, E.watch, "hardlink-write", hook, filepath.Join(work, "alias"))
	_ = E.ld.DefaultFileWrite(false)
	if got != exitBlocked {
		t.Errorf("default-allow: hardlink out of the denied subtree, then write: exit %d, want %d", got, exitBlocked)
	}
	// Removing the rule removes its guards.
	if err := E.ld.ForgetPath(denied); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "rename", proj, p2); got != exitOK {
		t.Errorf("after the deny rule is gone, rename of its former ancestor: exit %d, want 0", got)
	}
}

// The same for a quiet path: an ancestor cannot be moved, silently.
func TestQuietPathAncestorCannotBeRenamed(t *testing.T) {
	work := mkdir(t, "qwork")
	sec := mkdir(t, "qwork/conf")
	secret := filepath.Join(sec, "token")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.AllowPathWrites(work); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(work) }()
	if got := E.gated(t, E.watch, "rename", sec, filepath.Join(work, "c2")); got != exitOK {
		t.Fatalf("control: rename before the quiet rule: exit %d, want 0", got)
	}
	if err := E.ld.QuietDenyPath(secret); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(secret) }()
	var pid int
	prep := func(p uint32) { pid = int(p); E.watch(p) }
	if got := E.gated(t, prep, "rename", sec, filepath.Join(work, "c2")); got != exitBlocked {
		t.Errorf("rename of a quiet path's ancestor: exit %d, want %d", got, exitBlocked)
	}
	noEvents(t, pid, "quiet ancestor rename")
	if err := E.ld.UnquietDenyPath(secret); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "rename", sec, filepath.Join(work, "c2")); got != exitOK {
		t.Errorf("after the quiet rule is gone: exit %d, want 0", got)
	}
}

// ---- needs validation ----------------------------------------------------------

// A rename, link or create the KERNEL refuses (the caller has no permission on
// the directory) writes no seal and reserves nothing.
func TestQuietSealIsNotWrittenForAnOperationTheKernelRefuses(t *testing.T) {
	dir := mkdir(t, "quiet-perm")
	if err := os.Chmod(E.tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { // root-owned, not writable by others
		t.Fatal(err)
	}
	pub := mkdir(t, "quiet-perm-pub")
	if err := os.Chmod(pub, 0o777); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "secret.key")
	os.Remove(target)
	if err := E.ld.QuietDenyPath(target); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(target) }()
	// A file the unprivileged user owns, in a directory it may write.
	mine := filepath.Join(pub, "mine.txt")
	if err := os.WriteFile(mine, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(mine, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	// And one it does not own but can name.
	victim := filepath.Join(pub, "victim.txt")
	if err := os.WriteFile(victim, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := E.ld.VerdictCount()
	for _, act := range [][]string{
		{"rename", mine, target}, {"link", mine, target}, {"link", victim, target},
		{"rename", victim, target}, {"create", target},
	} {
		full := append([]string{"asuser", "65534"}, act...)
		got := E.gated(t, nil, full...)
		if got == exitInconclusive {
			t.Skip("cannot drop privileges here")
		}
		if _, err := os.Lstat(target); err == nil {
			t.Fatalf("%v by an unprivileged user SUCCEEDED; the test wants an operation the kernel refuses", act)
		}
	}
	for _, f := range []string{mine, victim} {
		if v := verdictOf(t, f); v&(1<<5) != 0 {
			t.Errorf("%s was quiet-sealed by an operation the kernel refused (verdict %#x)", f, v)
		}
	}
	if after, _ := E.ld.VerdictCount(); after != before {
		t.Errorf("refused operations left %d verdict entries behind", after-before)
	}
	if got := E.gated(t, E.watch, "open", victim); got != exitOK {
		t.Errorf("a file an unprivileged user merely NAMED is now off limits to watched processes: exit %d, want 0", got)
	}
	// The operation that DOES happen still seals.
	if err := os.Rename(victim, target); err != nil {
		t.Fatal(err)
	}
	if v := verdictOf(t, target); v&(1<<5) == 0 {
		t.Errorf("a rename that happened did not seal (verdict %#x)", v)
	}
}

// A seal holds through a handle after the file's last name is removed, and the
// verdict entry lives exactly as long as the inode.
func TestSealHoldsThroughAHandleAfterTheLastNameIsRemoved(t *testing.T) {
	dir := mkdir(t, "handle-seal")
	if err := E.ld.AllowPathWrites(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(dir) }()

	// Quiet deny: an O_PATH handle (no hook runs for it), the name removed, the
	// handle re-opened for read.
	secret := filepath.Join(dir, "secret.env")
	if err := os.WriteFile(secret, []byte("TOKEN"), 0o644); err != nil {
		t.Fatal(err)
	}
	sid := E.fileID(t, secret)
	if err := E.ld.QuietDenyPath(secret); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(secret) }()
	unlinkUnder := func(path string, id enforcer.FileID) func(uint32) {
		return func(pid uint32) {
			E.watch(pid)
			if err := os.Remove(path); err != nil {
				t.Fatalf("remove: %v", err)
			}
			time.Sleep(150 * time.Millisecond)
			if _, ok := E.ld.DumpVerdicts()[id]; !ok {
				t.Errorf("the verdict was dropped while a handle to the inode is still open")
			}
		}
	}
	if got := E.gated(t, unlinkUnder(secret, sid), "holdpath", secret, "r"); got != exitBlocked {
		t.Errorf("read of a quiet-denied file through a handle after its name was removed: exit %d, want %d", got, exitBlocked)
	}
	// Once the last handle is gone the inode is destroyed and the entry goes.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := E.ld.DumpVerdicts()[sid]; !ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, ok := E.ld.DumpVerdicts()[sid]; ok {
		t.Errorf("the verdict outlived the inode")
	}

	// Write seal: the same, re-opened for write.
	sealed := filepath.Join(dir, "sealed.conf")
	if err := os.WriteFile(sealed, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	wid := E.fileID(t, sealed)
	if err := E.ld.WriteDenyInode(wid); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, unlinkUnder(sealed, wid), "holdpath", sealed, "w"); got != exitBlocked {
		t.Errorf("write to a sealed file through a handle after its name was removed: exit %d, want %d", got, exitBlocked)
	}
	// Control: an unsealed file re-opens fine the same way.
	plain := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	plainUnlink := func(pid uint32) {
		E.watch(pid)
		if err := os.Remove(plain); err != nil {
			t.Fatalf("remove: %v", err)
		}
	}
	if got := E.gated(t, plainUnlink, "holdpath", plain, "r"); got != exitOK {
		t.Errorf("control: re-open of an unlinked UNSEALED file through its handle: exit %d, want 0", got)
	}
}

func TestWatchedRootCannotSigtrapOrDeprioritiseAProtectedPid(t *testing.T) {
	c, spid := sleeper(t)
	if err := E.ld.Protect(uint32(c.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unprotect(uint32(c.Process.Pid)) }()
	other, opid := sleeper(t)
	_ = other
	for _, m := range []struct {
		name string
		prep func(uint32)
	}{{"watched", E.watch}, {"egress-only", E.watchEgress}} {
		if got := E.gated(t, m.prep, "perf-sigtrap", spid); got != exitBlocked {
			t.Errorf("%s: perf sigtrap on a protected pid: exit %d, want %d", m.name, got, exitBlocked)
		}
		if got := E.gated(t, m.prep, "ioprio", spid); got != exitBlocked {
			t.Errorf("%s: ioprio_set on a protected pid: exit %d, want %d", m.name, got, exitBlocked)
		}
	}
	if !alive(c) {
		t.Fatalf("the protected process died")
	}
	// Controls: the calls work at all, on an unprotected target.
	if got := E.gated(t, E.watch, "perf-sigtrap", opid); got == exitBlocked {
		t.Logf("perf sigtrap on an ordinary pid is refused here too (kernel policy); the protected-pid refusal above is not attributable to the engine alone")
	}
	if got := E.gated(t, nil, "ioprio", opid); got != exitOK {
		t.Errorf("control: unwatched ioprio_set on an ordinary pid: exit %d, want 0", got)
	}
	if got := E.gated(t, nil, "ioprio", spid); got != exitOK {
		t.Errorf("unwatched ioprio_set on a protected pid with stop-protect off: exit %d, want 0", got)
	}
}

// With stop-protect on, an UNWATCHED root process cannot attach to the daemon
// either (it would be a way to stop it); an unlock window lifts that.
func TestUnwatchedRootCannotPtraceTheDaemonUnderStopProtect(t *testing.T) {
	c, spid := sleeper(t)
	if err := E.ld.Protect(uint32(c.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unprotect(uint32(c.Process.Pid)) }()
	if got := E.gated(t, nil, "ptrace", spid); got != exitOK {
		t.Fatalf("control: stop-protect off, unwatched attach: exit %d, want 0", got)
	}
	if err := E.ld.SetStopProtect(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Lock(); _ = E.ld.SetStopProtect(false) }()
	if got := E.gated(t, nil, "ptrace", spid); got != exitBlocked {
		t.Errorf("stop-protect on: unwatched attach to a protected pid: exit %d, want %d", got, exitBlocked)
	}
	if err := E.ld.Unlock(30 * time.Second); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, nil, "ptrace", spid); got != exitOK {
		t.Errorf("inside the unlock window: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "ptrace", spid); got != exitBlocked {
		t.Errorf("a WATCHED attach inside the unlock window: exit %d, want %d", got, exitBlocked)
	}
}

// Deny-by-name fed from DNS answers, and who may feed it:
//   - an answer from a TRUSTED resolver for a denied name denies its address
//     outright, an explicitly allowed address included (a name deny beats
//     trust: the shared address you allowed earlier now serves a denied name);
//   - with resolvers programmed, an answer from any OTHER source writes
//     nothing at all, so a local user who can receive a crafted answer cannot
//     deny an address governed processes are allowed to use;
//   - an exempt address is never denied.
func TestTrustedSourceAnswerBeatsAnExplicitAllowAndAnUntrustedOneWritesNothing(t *testing.T) {
	const allowedAddr, plainAddr = "127.0.0.111", "127.0.0.112"
	ap, pp := listenAt(t, allowedAddr), listenAt(t, plainAddr)
	aip, pip := net.ParseIP(allowedAddr), net.ParseIP(plainAddr)
	rs := resolverSock(t) // answers come from 127.0.0.1:53
	defer rs.Close()
	if err := E.ld.AllowEgress(aip, portNum(t, ap)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetEgress(aip, portNum(t, ap)) }()
	if err := E.ld.DenyName("*.attacker.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = E.ld.UndenyName("*.attacker.hn.test")
		_ = E.ld.FlushObservedNameDenies()
		_ = E.ld.SetDNSResolvers([]net.IP{net.ParseIP("127.0.0.1")})
	}()
	_ = os.Chmod(E.tmp, 0o777)
	// answer delivers a denied-name answer naming BOTH addresses to an
	// unprivileged, unwatched receiver.
	answer := func(tag string) int {
		portfile := filepath.Join(E.tmp, "dnsport-src-"+tag)
		os.Remove(portfile)
		return E.gated(t, func(pid uint32) {
			data, err := os.ReadFile(portfile)
			if err != nil {
				t.Errorf("read portfile: %v", err)
				return
			}
			var p int
			fmt.Sscanf(string(data), "%d", &p)
			_, _ = rs.WriteTo(dnsResponse("x.attacker.hn.test", aip, pip), &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: p})
		}, "asuser", "65534", "dns-connect", portfile, plainAddr, pp)
	}

	// 1. The source is NOT a programmed resolver: nothing is written.
	if err := E.ld.SetDNSResolvers([]net.IP{net.ParseIP("127.0.0.9")}); err != nil {
		t.Fatal(err)
	}
	if got := answer("untrusted"); got == exitInconclusive {
		t.Skip("the unprivileged helper never received the datagram")
	}
	if d, _ := E.ld.NameDenied(pip); d {
		t.Errorf("an answer from an untrusted source wrote a deny for %s", plainAddr)
	}
	if d, _ := E.ld.NameDenied(aip); d {
		t.Errorf("an answer from an untrusted source wrote a deny for the allowed %s", allowedAddr)
	}
	if got := E.gated(t, E.watch, "connect", allowedAddr, ap); got != exitOK {
		t.Errorf("untrusted source: the explicitly allowed address: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "connect", plainAddr, pp); got != exitOK {
		t.Errorf("untrusted source: the default-allowed address: exit %d, want 0", got)
	}

	// 2. The source IS a programmed resolver: both are denied, the explicit
	// allow included.
	if err := E.ld.SetDNSResolvers([]net.IP{net.ParseIP("127.0.0.1")}); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.SetNameDenyExempt(nil); err != nil { // resolvers are exempt by default; the targets are not
		t.Fatal(err)
	}
	_ = answer("trusted")
	if d, _ := E.ld.NameDenied(aip); !d {
		t.Fatalf("control: the trusted answer was not observed; the test proves nothing")
	}
	if got := E.gated(t, E.watch, "connect", plainAddr, pp); got != exitBlocked {
		t.Errorf("trusted source: an address with no explicit allow: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", allowedAddr, ap); got != exitBlocked {
		t.Errorf("trusted source: an EXPLICITLY ALLOWED address named by a denied name's answer: exit %d, want %d (a name deny beats trust)", got, exitBlocked)
	}
	if got := E.gated(t, nil, "connect", allowedAddr, ap); got != exitOK {
		t.Errorf("an unwatched process: exit %d, want 0", got)
	}
	// 3. An exempt address is never denied, trusted source or not.
	if err := E.ld.ForgetNameDeny(aip); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.SetNameDenyExempt([]net.IP{aip}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.SetNameDenyExempt(nil) }()
	_ = answer("exempt")
	if got := E.gated(t, E.watch, "connect", allowedAddr, ap); got != exitOK {
		t.Errorf("an EXEMPT address was denied by a trusted answer: exit %d, want 0", got)
	}

	// 4. No resolver set programmed (port-only trust, an explicit choice): an
	// answer is acted on, but only against the egress default.
	_ = E.ld.SetNameDenyExempt(nil)
	_ = E.ld.FlushObservedNameDenies()
	if err := E.ld.SetDNSResolvers(nil); err != nil {
		t.Fatal(err)
	}
	_ = answer("portonly")
	if got := E.gated(t, E.watch, "connect", plainAddr, pp); got != exitBlocked {
		t.Errorf("port-only trust: default-allowed address: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", allowedAddr, ap); got != exitOK {
		t.Errorf("port-only trust: an explicitly allowed address was denied by an unvouched answer: exit %d, want 0", got)
	}

	// AF_UNSPEC bind of the DNS port.
	if got := E.gated(t, nil, "bind53-unspec"); got == exitOK {
		if got := E.gated(t, E.watch, "bind53-unspec"); got != exitBlocked {
			t.Errorf("watched bind of port 53 with an AF_UNSPEC name: exit %d, want %d", got, exitBlocked)
		}
	} else {
		t.Logf("an AF_UNSPEC bind of port 53 does not work here even unwatched (exit %d); nothing to refuse", got)
	}
}

// Filling the observed-deny table does not make it forget: it fails closed -
// the egress default stops allowing - until room is made.
func TestObservedNameDenyTableFailsClosedWhenFull(t *testing.T) {
	rs := resolverSock(t)
	defer rs.Close()
	const explicit = "127.0.0.113"
	ep := listenAt(t, explicit)
	if err := E.ld.AllowEgress(net.ParseIP(explicit), portNum(t, ep)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetEgress(net.ParseIP(explicit), portNum(t, ep)) }()
	if err := E.ld.DenyName("*.flood.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyName("*.flood.hn.test"); _ = E.ld.FlushObservedNameDenies() }()
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Fatalf("control: default-allow connect before the flood: exit %d, want 0", got)
	}
	const per, datagrams = 110, 320 // 110 A records per answer, v4 + NAT64 key each
	portfile := filepath.Join(E.tmp, "dnsport-flood")
	os.Remove(portfile)
	got := E.gated(t, func(pid uint32) {
		data, err := os.ReadFile(portfile)
		if err != nil {
			t.Errorf("read portfile: %v", err)
			return
		}
		var p int
		fmt.Sscanf(string(data), "%d", &p)
		dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: p}
		n := 0
		for d := 0; d < datagrams; d++ {
			ips := make([]net.IP, 0, per)
			for i := 0; i < per; i++ {
				ips = append(ips, net.IPv4(10, byte(n>>16), byte(n>>8), byte(n)).To4())
				n++
			}
			if _, err := rs.WriteTo(dnsResponse("f.flood.hn.test", ips...), dst); err != nil {
				t.Errorf("send: %v", err)
				return
			}
			if d%16 == 15 {
				time.Sleep(2 * time.Millisecond)
			}
		}
	}, "dns-recv-many", portfile, fmtInt(datagrams))
	if got != exitOK {
		t.Skipf("the receiver did not get every datagram (exit %d)", got)
	}
	if !E.ld.NameDenyOverflow() {
		t.Fatalf("70400 observed denies did not fill a 65536-entry table; the test proves nothing")
	}
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitBlocked {
		t.Errorf("table full: a default-allow connect still passes (an evicted or unrecorded deny would too): exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", explicit, ep); got != exitOK {
		t.Errorf("table full: an explicitly allowed address: exit %d, want 0", got)
	}
	if got := E.gated(t, nil, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Errorf("table full: an unwatched process: exit %d, want 0", got)
	}
	if err := E.ld.FlushObservedNameDenies(); err != nil {
		t.Fatal(err)
	}
	if E.ld.NameDenyOverflow() {
		t.Errorf("overflow still set after the flush")
	}
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Errorf("after the flush: exit %d, want 0", got)
	}
}

// A denied name's answer that arrives in page fragments (not one flat buffer)
// is still read, and its address denied.
func TestDeniedNameAnswerDeliveredInPageFragmentsIsStillBlocked(t *testing.T) {
	if !E.ld.PagedDNS() {
		t.Skip("the kernel's memory-layout symbols are hidden; paged datagrams cannot be read here")
	}
	const addr = "127.0.0.114"
	port := listenAt(t, addr)
	ip := net.ParseIP(addr)
	if err := E.ld.DenyName("paged.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyName("paged.hn.test"); _ = E.ld.ForgetNameDeny(ip) }()
	resp := dnsResponse("paged.hn.test", ip)

	portfile := filepath.Join(E.tmp, "dnsport-paged")
	os.Remove(portfile)
	sent := false
	got := E.gated(t, func(pid uint32) {
		E.watch(pid)
		data, err := os.ReadFile(portfile)
		if err != nil {
			t.Errorf("read portfile: %v", err)
			return
		}
		var p int
		fmt.Sscanf(string(data), "%d", &p)
		// A UDP socket on port 53, and the payload SPLICED into it from a
		// pipe: the kernel attaches the pipe's pages to the datagram instead
		// of copying them, so the payload is not in the linear part.
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		if err != nil {
			t.Errorf("socket: %v", err)
			return
		}
		defer syscall.Close(fd)
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: 53, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			t.Skipf("cannot bind 127.0.0.1:53: %v", err)
		}
		if err := syscall.Connect(fd, &syscall.SockaddrInet4{Port: p, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			t.Errorf("connect: %v", err)
			return
		}
		var pfd [2]int
		if err := syscall.Pipe(pfd[:]); err != nil {
			t.Errorf("pipe: %v", err)
			return
		}
		defer syscall.Close(pfd[0])
		defer syscall.Close(pfd[1])
		if _, err := syscall.Write(pfd[1], resp); err != nil {
			t.Errorf("pipe write: %v", err)
			return
		}
		if n, err := syscall.Splice(pfd[0], nil, fd, nil, len(resp), 0); err != nil || int(n) != len(resp) {
			t.Errorf("splice: %d, %v", n, err)
			return
		}
		sent = true
	}, "dns-connect", portfile, addr, port)
	if !sent || got == exitInconclusive {
		t.Skip("the paged datagram was not delivered")
	}
	if got != exitBlocked {
		t.Fatalf("a denied name's answer delivered in page fragments was not read: exit %d, want %d", got, exitBlocked)
	}
}

// ---- unvalidated candidates -------------------------------------------------------

func TestPerMessageSourceRouteIsRefused(t *testing.T) {
	if got := E.gated(t, nil, "cmsg-send", "srr", E.allowedIP, E.aport()); got != exitOK {
		t.Skipf("control: an unwatched per-message source route cannot be sent here (exit %d)", got)
	}
	for _, m := range []struct {
		name string
		prep func(uint32)
	}{{"watched", E.watch}, {"egress-only", E.watchEgress}} {
		if got := E.gated(t, m.prep, "cmsg-send", "srr", E.allowedIP, E.aport()); got != exitBlocked {
			t.Errorf("%s: send with an IP_RETOPTS source route: exit %d, want %d", m.name, got, exitBlocked)
		}
		if got := E.gated(t, m.prep, "cmsg-send", "tos", E.allowedIP, E.aport()); got != exitOK {
			t.Errorf("%s: send with a harmless IP_TOS control message: exit %d, want 0", m.name, got)
		}
	}
}

// A TCP socket connected before the watch to a denied peer: a send that names
// an allowed address is still judged by the peer.
func TestStreamSendWithANameIsJudgedByItsPeer(t *testing.T) {
	if got := E.gated(t, E.watch, "preconnect-send-named", E.deniedIP, E.dport(), E.allowedIP, E.aport()); got != exitBlocked {
		t.Errorf("send on a pre-watch TCP socket to a denied peer, with an allowed msg_name: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "preconnect-send-named", E.allowedIP, E.aport(), E.deniedIP, E.dport()); got != exitOK {
		t.Errorf("send on a TCP socket to an allowed peer, with a denied msg_name (ignored by TCP): exit %d, want 0", got)
	}
}

// A unix path allow is bound to the socket that is reached, not to the string
// the caller passed: a symlink at the allowed path leads nowhere new.
func TestUnixAllowIsBoundToTheSocketNotTheString(t *testing.T) {
	allowed := filepath.Join(E.tmp, "ua-ok.sock")
	privileged := filepath.Join(E.tmp, "ua-priv.sock")
	for _, p := range []string{allowed, privileged} {
		os.Remove(p)
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go acceptLoopHold(ln)
	}
	pd := filepath.Join(E.tmp, "ua-priv.dgram")
	os.Remove(pd)
	pc, err := net.ListenPacket("unixgram", pd)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	if err := E.ld.AllowUnixPath(allowed); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetUnixPath(allowed) }()
	if got := E.gated(t, E.watch, "unixstream", allowed); got != exitOK {
		t.Fatalf("control: the allowed socket: exit %d, want 0", got)
	}
	// The attack's end state: the allowed NAME now leads to another socket.
	link := filepath.Join(E.tmp, "ua-link.sock")
	os.Remove(link)
	if err := os.Symlink(privileged, link); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.AllowUnixPath(link); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetUnixPath(link) }()
	var pid int
	prep := func(p uint32) { pid = int(p); E.watch(p) }
	if got := E.gated(t, prep, "unixstream", link); got != exitBlocked {
		t.Errorf("connect through a symlink at an ALLOWED path to a socket that is not allowed: exit %d, want %d", got, exitBlocked)
	}
	if evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Target == privileged }); len(evs) == 0 {
		t.Errorf("the denial does not name the socket that was actually reached (%s)", privileged)
	}
	dlink := filepath.Join(E.tmp, "ua-link.dgram")
	os.Remove(dlink)
	if err := os.Symlink(pd, dlink); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.AllowUnixPath(dlink); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetUnixPath(dlink) }()
	if got := E.gated(t, E.watch, "unixdgram", dlink); got != exitBlocked {
		t.Errorf("datagram through a symlink at an allowed path: exit %d, want %d", got, exitBlocked)
	}
	// Reached by ANY name, the allowed socket is allowed.
	alias := filepath.Join(E.tmp, "ua-alias.sock")
	os.Remove(alias)
	if err := os.Symlink(allowed, alias); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "unixstream", alias); got != exitOK {
		t.Errorf("the allowed socket reached through another name: exit %d, want 0", got)
	}
}

// connect(0.0.0.0) from a socket bound to a local address goes to THAT address.
func TestUnspecifiedDestinationIsJudgedAtTheBoundSource(t *testing.T) {
	const bound = "127.0.0.115"
	l, err := net.Listen("tcp", bound+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go acceptLoop(l)
	_, port, _ := net.SplitHostPort(l.Addr().String())
	if got := E.gated(t, nil, "bind-connect0", bound, port); got != exitOK {
		t.Skipf("control: connect(0.0.0.0) from a bound socket does not reach the bound address here (exit %d)", got)
	}
	if got := E.gated(t, E.watch, "bind-connect0", bound, port); got != exitOK {
		t.Fatalf("control: watched, nothing denied: exit %d, want 0", got)
	}
	if err := E.ld.DenyEgress(net.ParseIP(bound), portNum(t, port)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetEgress(net.ParseIP(bound), portNum(t, port)) }()
	if got := E.gated(t, E.watch, "bind-connect0", bound, port); got != exitBlocked {
		t.Errorf("connect(0.0.0.0:<port>) from a socket bound to an address whose port is denied: exit %d, want %d", got, exitBlocked)
	}
}

// A key the old policy denied, and the new policy both allows (literal) and
// denies (a host that resolves to it): mid-replace it is never open.
func TestReprogramNeverPassesThroughAnAllowOnAKeyBothPoliciesDeny(t *testing.T) {
	defer restoreBaseline(t)
	const addr = "127.0.0.116"
	port := listenAt(t, addr)
	pn := mustPort(port)
	old := &compile.MapEntries{DefaultEgress: 2, DefaultFileWrite: 2, EgressRules: []policy.EgressRule{
		{Action: policy.Deny, Host: addr, Port: pn},
	}}
	if _, _, err := E.ld.Reprogram(old, nil); err != nil {
		t.Fatal(err)
	}
	nu := &compile.MapEntries{DefaultEgress: 2, DefaultFileWrite: 2, EgressRules: []policy.EgressRule{
		{Action: policy.Allow, Host: addr, Port: pn},
		{Action: policy.Deny, Host: "both.hn.test", Port: pn},
	}}
	mid := -1
	resolve := func(string) ([]net.IP, error) {
		mid = E.gated(t, E.watch, "connect", addr, port) // the literal allow has been processed
		return []net.IP{net.ParseIP(addr)}, nil
	}
	if _, _, err := E.ld.Reprogram(nu, resolve); err != nil {
		t.Fatal(err)
	}
	if mid != exitBlocked {
		t.Errorf("mid-replace, a key both policies deny was reachable: exit %d, want %d", mid, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitBlocked {
		t.Errorf("after the replace: exit %d, want %d", got, exitBlocked)
	}
	// A real change from deny to allow still lands.
	only := &compile.MapEntries{DefaultEgress: 2, DefaultFileWrite: 2, EgressRules: []policy.EgressRule{
		{Action: policy.Allow, Host: addr, Port: pn},
	}}
	if _, _, err := E.ld.Reprogram(only, nil); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitOK {
		t.Errorf("a policy that only allows the key: exit %d, want 0", got)
	}
}

// A zombie is never marked, and a process born with a recycled pid does not
// inherit a mark left for the dead one.
func TestZombieIsNeverMarkedAndARecycledPidIsBornUnwatched(t *testing.T) {
	cmd := exec.Command(E.helper, "zombie")
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("read zombie pid: %v", err)
	}
	var zpid int
	if _, err := fmt.Sscanf(line, "C %d", &zpid); err != nil {
		t.Fatalf("parse %q: %v", line, err)
	}
	top := uint32(cmd.Process.Pid)
	if err := E.ld.Watch(top); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unwatch(top) }()
	tree, _, _ := E.ld.TreeRootOf(top)
	if err := E.ld.WatchInto(uint32(zpid), tree); !errors.Is(err, loader.ErrProcessGone) {
		t.Errorf("WatchInto a zombie: %v, want ErrProcessGone", err)
	}
	adopted, err := E.ld.AdoptDescendants(top)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range adopted {
		if p == uint32(zpid) {
			t.Errorf("AdoptDescendants marked a zombie (pid %d)", zpid)
		}
	}
	if _, present, _ := E.ld.WatchedValue(uint32(zpid)); present {
		t.Errorf("a watch mark exists for the zombie pid %d", zpid)
	}

	// A mark written for a pid that is already dead (Watch does not check),
	// and then that number handed to a new process.
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	dpid := dead.Process.Pid
	if err := E.ld.Watch(uint32(dpid)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unwatch(uint32(dpid)) }()
	if err := os.WriteFile("/proc/sys/kernel/ns_last_pid", []byte(fmtInt(dpid-1)), 0o644); err != nil {
		t.Skipf("cannot steer pid allocation: %v", err)
	}
	reborn := exec.Command(E.helper, "open", "/dev/null")
	reborn.Env = append(os.Environ(), "NO_STOP=1")
	if err := reborn.Start(); err != nil {
		t.Fatal(err)
	}
	got := reborn.Process.Pid
	_ = reborn.Wait()
	if got != dpid {
		t.Skipf("the kernel gave pid %d, not the recycled %d; the recycled-pid half was not exercised", got, dpid)
	}
	// The process is gone again (exit removed any entry), so observe it the
	// other way: run one that stays, and look while it lives.
	if err := E.ld.Watch(uint32(dpid)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/proc/sys/kernel/ns_last_pid", []byte(fmtInt(dpid-1)), 0o644); err != nil {
		t.Skip("cannot steer pid allocation twice")
	}
	stay := exec.Command("sleep", "30")
	if err := stay.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stay.Process.Kill(); _, _ = stay.Process.Wait() }()
	if stay.Process.Pid != dpid {
		t.Skipf("the kernel gave pid %d, not the recycled %d", stay.Process.Pid, dpid)
	}
	if _, present, _ := E.ld.WatchedValue(uint32(dpid)); present {
		t.Errorf("a NEW process with recycled pid %d was born carrying a dead process's watch mark", dpid)
	}
}

// ---- neighbouring gaps --------------------------------------------------------------

// What an egress-only process may create is a short list; every other address
// family is refused, AF_RXRPC among them.
func TestEgressOnlySocketFamiliesAreAnAllowlist(t *testing.T) {
	for _, s := range [][]string{
		{"socket", "33", "2", "2"},   // AF_RXRPC over IPv4
		{"socket", "43", "1", "0"},   // AF_SMC
		{"socket", "21", "5", "0"},   // AF_RDS
		{"socket", "30", "2", "0"},   // AF_TIPC
		{"socket", "38", "5", "0"},   // AF_ALG
		{"socket", "40", "1", "0"},   // AF_VSOCK
		{"socket", "17", "3", "768"}, // AF_PACKET
	} {
		if got := E.gated(t, E.watchEgress, s...); got != exitBlocked {
			t.Errorf("egress-only %v: exit %d, want %d", s, got, exitBlocked)
		}
	}
	for _, s := range [][]string{{"socket", "2", "1", "0"}, {"socket", "10", "2", "0"}, {"socket", "1", "2", "0"}, {"netlink", "0"}, {"netlink", "12"}} {
		if got := E.gated(t, E.watchEgress, s...); got != exitOK {
			t.Errorf("egress-only %v: exit %d, want 0", s, got)
		}
	}
}

// A pre-existing child adopted into an EGRESS-ONLY tree is egress-only under
// the tree's handle, not fully watched with no handle.
func TestAdoptionIntoAnEgressOnlyTreeKeepsItsModeAndHandle(t *testing.T) {
	h := newHandle()
	defer func() { _ = E.ld.ClearEgressHandle(h) }()
	other := listenAt(t, "127.0.0.1")
	if err := E.ld.AllowEgressFor(h, net.ParseIP("127.0.0.1"), uint16(E.allowedPt)); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(E.helper, "degraded", "connect", "127.0.0.1", other)
	cmd.Env = append(os.Environ(), "NO_STOP=1")
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	top := uint32(cmd.Process.Pid)
	kill := func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		kill()
		t.Fatalf("read child pid: %v", err)
	}
	var cpid int
	if _, err := fmt.Sscanf(line, "C %d", &cpid); err != nil {
		kill()
		t.Fatalf("parse %q", line)
	}
	if !waitProcState(cpid, 'T', 5*time.Second) {
		kill()
		t.Fatalf("child did not stop")
	}
	if err := E.ld.WatchEgressHandle(top, h); err != nil {
		kill()
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unwatch(top); _ = E.ld.Unwatch(uint32(cpid)) }()
	if _, err := E.ld.AdoptDescendants(top); err != nil {
		kill()
		t.Fatal(err)
	}
	if v, present, _ := E.ld.WatchedValue(uint32(cpid)); !present || v != 2 {
		t.Errorf("adopted child's watch mode = (%d, %v), want egress-only (2)", v, present)
	}
	if got, ok := E.ld.EgressHandleOf(uint32(cpid)); !ok || got != h {
		t.Errorf("adopted child's handle = (%d, %v), want %d", got, ok, h)
	}
	// The machine default is allow; only the handle's list can refuse this.
	_ = syscall.Kill(cpid, syscall.SIGCONT)
	err = cmd.Wait()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	}
	if code != exitBlocked {
		t.Errorf("adopted child's connect to a port its tree's handle does not list: exit %d, want %d", code, exitBlocked)
	}
}

// A deny and an allow for the same path: the deny wins whatever the order, and
// a replace never passes through the allow.
func TestFileRuleForOnePathIsDenyWhateverTheOrder(t *testing.T) {
	defer restoreBaseline(t)
	dir := mkdir(t, "rule-order")
	f := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, rules := range [][]policy.FileRule{
		{{Action: policy.Deny, Path: dir}, {Action: policy.Allow, Path: dir}},
		{{Action: policy.Allow, Path: dir}, {Action: policy.Deny, Path: dir}},
	} {
		me := &compile.MapEntries{DefaultEgress: 1, DefaultFileWrite: 1, FileRules: rules,
			EgressRules: []policy.EgressRule{{Action: policy.Deny, Host: E.deniedIP, Port: E.deniedPort}}}
		if _, _, err := E.ld.Reprogram(me, nil); err != nil {
			t.Fatal(err)
		}
		if got := E.gated(t, E.watch, "openw", f); got != exitBlocked {
			t.Errorf("rules %v: write under a path both allowed and denied: exit %d, want %d", rules, got, exitBlocked)
		}
	}
	if err := E.ld.Reset(); err != nil {
		t.Fatal(err)
	}
	_ = strings.TrimSpace("")
}
