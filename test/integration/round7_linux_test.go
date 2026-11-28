//go:build linux && integration

package integration

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/loader"
	"github.com/interposed/engine/policy"
)

// ---- round 7: the twelve needs-validation leads of engine audit run 4 ------

const quietBit = 1 << 5 // ID_QUIET_DENIED

// ---- 1. engine/bpf-file/detached-mount-clone-path-alias ---------------------

// A fully watched root process clones the mount under a write-denied subtree
// with open_tree(OPEN_TREE_CLONE) and, without ever attaching the clone,
// write-opens a file through it. The clone must not shed the subtree's deny.
func TestDetachedTreeCloneDoesNotShedASubtreeDeny(t *testing.T) {
	work := mkdir(t, "r7-clone")
	prot := mkdir(t, "r7-clone/protected")
	f := filepath.Join(prot, "f")
	writeFile(t, f)
	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	if err := E.ld.DenyPathWrites(prot); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(prot) }()
	if v := verdictOf(t, f); v != 0 {
		t.Logf("note: the file carries inode verdict %#x (the lead assumes none)", v)
	}
	if got := E.gated(t, E.watch, "openw", f); got != exitBlocked {
		t.Fatalf("control: watched write-open of the protected file: exit %d, want %d", got, exitBlocked)
	}
	check := func(label string) {
		for _, c := range []struct{ dir, rel string }{{prot, "f"}, {work, "protected/f"}} {
			got := E.gated(t, E.watch, "opentree-write", c.dir, c.rel)
			if got == exitInconclusive {
				t.Skipf("open_tree(OPEN_TREE_CLONE) is not available to root here")
			}
			if got != exitBlocked {
				t.Errorf("%s: write through a detached clone of %s (rel %s): exit %d, want %d", label, c.dir, c.rel, got, exitBlocked)
			}
		}
	}
	check("host-mntns requirement off")
	if err := E.ld.SetRequireHostMountNS(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.SetRequireHostMountNS(false) }()
	check("host-mntns requirement on")
}

// A clone of a tree with NO rule on it stays usable: the fix must not refuse
// every open_tree a watched process makes when nothing is protected there.
func TestDetachedTreeCloneOfAnUnprotectedTreeStaysWritable(t *testing.T) {
	d := mkdir(t, "r7-clone-free")
	writeFile(t, filepath.Join(d, "f"))
	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	got := E.gated(t, E.watch, "opentree-write", d, "f")
	if got == exitInconclusive {
		t.Skip("open_tree(OPEN_TREE_CLONE) is not available to root here")
	}
	if got != exitOK {
		t.Fatalf("write through a clone of an unprotected tree with no path guard anywhere: exit %d, want %d", got, exitOK)
	}
}

// ---- 2. engine/bpf-file/quiet-exchange-arrival-unsealed-then-linked --------

func renameExchange(t *testing.T, a, b string) {
	t.Helper()
	if err := unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE); err != nil {
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("RENAME_EXCHANGE not supported here: %v", err)
		}
		t.Fatalf("renameat2 exchange: %v", err)
	}
}

// An inode that an UNWATCHED process exchanges onto a quiet-listed path must
// be sealed like any other arrival, whichever way round the exchange is
// named, and a watched process must not be able to give it a readable name.
func TestQuietSealHoldsForARenameExchangeArrival(t *testing.T) {
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatal(err)
	}
	for _, swap := range []bool{false, true} {
		name := "fresh-first"
		if swap {
			name = "target-first"
		}
		t.Run(name, func(t *testing.T) {
			dir := mkdir(t, "r7-qx-"+name)
			target := filepath.Join(dir, "secret")
			if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := E.ld.QuietDenyPath(target); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = E.ld.UnquietDenyPath(target) }()
			fresh := filepath.Join(dir, ".fresh")
			if err := os.WriteFile(fresh, []byte("new"), 0o600); err != nil {
				t.Fatal(err)
			}
			allowed := mkdir(t, "r7-qx-"+name+"-out")
			if err := E.ld.AllowPathWrites(allowed); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = E.ld.ForgetPath(allowed) }()
			if got := E.gated(t, E.watch, "open", target); got != exitBlocked {
				t.Fatalf("control: watched read of the quiet path: exit %d, want %d", got, exitBlocked)
			}
			if swap {
				renameExchange(t, target, fresh)
			} else {
				renameExchange(t, fresh, target)
			}
			if v := verdictOf(t, fresh); v&quietBit == 0 {
				t.Errorf("the inode exchanged AWAY from the quiet path lost its seal (verdict %#x)", v)
			}
			if v := verdictOf(t, target); v&quietBit == 0 {
				t.Errorf("the inode exchanged ONTO the quiet path is not sealed (verdict %#x)", v)
			}
			alias := filepath.Join(allowed, "alias")
			got := E.gated(t, E.watch, "hardlink-read", target, alias)
			if got == exitInconclusive {
				t.Skip("the link itself was refused by the kernel (protected_hardlinks)")
			}
			if got != exitBlocked {
				t.Errorf("watched link of the quiet path to an allowed name, then read: exit %d, want %d", got, exitBlocked)
			}
		})
	}
}

// A regular file an UNWATCHED process makes at a quiet path with mknod(2),
// then fills in place, must be sealed: a watched process must not read it
// through a new name.
func TestQuietSealHoldsForAnUnwatchedMknodArrival(t *testing.T) {
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatal(err)
	}
	dir := mkdir(t, "r7-qmknod")
	p := filepath.Join(dir, "secret")
	os.Remove(p)
	if err := E.ld.QuietDenyPath(p); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(p) }()
	allowed := mkdir(t, "r7-qmknod-out")
	if err := E.ld.AllowPathWrites(allowed); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(allowed) }()
	if err := unix.Mknod(p, unix.S_IFREG|0o600, 0); err != nil {
		t.Fatalf("mknod: %v", err)
	}
	if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := verdictOf(t, p); v&quietBit == 0 {
		t.Errorf("a file mknod'ed onto the quiet path is not sealed (verdict %#x)", v)
	}
	got := E.gated(t, E.watch, "hardlink-read", p, filepath.Join(allowed, "alias"))
	if got == exitInconclusive {
		t.Skip("the link itself was refused by the kernel")
	}
	if got != exitBlocked {
		t.Errorf("watched link of a mknod'ed quiet file to an allowed name, then read: exit %d, want %d", got, exitBlocked)
	}
}

// ---- 3. engine/bpf-file/read-seal-inode-only-shed-by-replacement -----------

// confidentialPolicy programs a policy whose only file rule marks secret
// Confidential (and allows it), the way the daemon would.
func confidentialPolicy(t *testing.T, secret string) {
	t.Helper()
	p := &policy.Policy{File: []policy.FileRule{{Action: policy.Allow, Path: secret, Confidential: true}}}
	me, err := compile.Compile(p, nil)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	me.DefaultEgress = 1
	me.DefaultFileWrite = 1
	me.EgressRules = append(me.EgressRules, policy.EgressRule{Action: policy.Deny, Host: E.deniedIP, Port: E.deniedPort})
	if _, _, err := E.ld.Reprogram(me, nil); err != nil {
		t.Fatalf("Reprogram: %v", err)
	}
}

// A file marked Confidential stays unreadable to a watched process when an
// unwatched writer replaces it, by write-temp-and-rename or by delete and
// re-create: the rule names the path, the new contents are the secret.
func TestConfidentialSealSurvivesReplacementOfTheFile(t *testing.T) {
	for _, how := range []string{"rename-over", "delete-recreate"} {
		t.Run(how, func(t *testing.T) {
			defer restoreBaseline(t)
			defer func() { _ = E.ld.Reset() }()
			dir := mkdir(t, "r7-conf-"+how)
			secret := filepath.Join(dir, "token")
			if err := os.WriteFile(secret, []byte("old-secret"), 0o644); err != nil {
				t.Fatal(err)
			}
			confidentialPolicy(t, secret)
			if got := E.gated(t, E.watch, "open", secret); got != exitBlocked {
				t.Fatalf("control: watched read of the confidential file: exit %d, want %d", got, exitBlocked)
			}
			switch how {
			case "rename-over":
				tmp := secret + ".tmp"
				if err := os.WriteFile(tmp, []byte("new-secret"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, secret); err != nil {
					t.Fatal(err)
				}
			case "delete-recreate":
				if err := os.Remove(secret); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(secret, []byte("new-secret"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if got := E.gated(t, E.watch, "open", secret); got != exitBlocked {
				t.Errorf("watched read of the confidential path after an unwatched %s: exit %d, want %d", how, got, exitBlocked)
			}
		})
	}
}

// The path half of confidentiality is about that path only: a neighbour in
// the same directory stays readable.
func TestConfidentialPathRuleDoesNotHideItsNeighbours(t *testing.T) {
	defer restoreBaseline(t)
	defer func() { _ = E.ld.Reset() }()
	dir := mkdir(t, "r7-conf-nb")
	secret := filepath.Join(dir, "token")
	other := filepath.Join(dir, "token2")
	writeFile(t, secret)
	writeFile(t, other)
	confidentialPolicy(t, secret)
	if got := E.gated(t, E.watch, "open", other); got != exitOK {
		t.Fatalf("watched read of a neighbour of a confidential file: exit %d, want %d", got, exitOK)
	}
}

// ---- 4. engine/bpf-file/verdict-by-id-fillable-by-unprivileged-kernel-marks -

func publicTmp(t *testing.T) {
	t.Helper()
	if err := os.Chmod(E.tmp, 0o755); err != nil {
		t.Fatal(err)
	}
}

// An unprivileged, unwatched user linking files in a directory nested deeper
// than the kernel's ancestor walk must not be able to grow the shared
// identity map: those links touch no protected subtree.
func TestUnwatchedDeepLinksDoNotGrowTheVerdictMap(t *testing.T) {
	protectedDir(t, "r7-deepalias", nil) // turns on path guards
	publicTmp(t)
	root := filepath.Join(E.tmp, "r7-deep")
	defer os.RemoveAll(root)
	comps := make([]string, 0, 131)
	comps = append(comps, root)
	for i := 0; i < 130; i++ {
		comps = append(comps, "d")
	}
	deep := filepath.Join(comps...)
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	for p := deep; len(p) >= len(root); p = filepath.Dir(p) {
		if err := os.Chown(p, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	const n = 32
	for i := 0; i < n; i++ {
		f := filepath.Join(deep, "f"+strconv.Itoa(i))
		writeFile(t, f)
		if err := os.Chown(f, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	n0, err := E.ld.VerdictCount()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		f := filepath.Join(deep, "f"+strconv.Itoa(i))
		got := E.gated(t, nil, "asuser", "65534", "link", f, f+".l")
		if got == exitInconclusive {
			t.Skip("cannot drop privileges here")
		}
		if got != exitOK {
			t.Fatalf("unwatched unprivileged link %d: exit %d, want %d", i, got, exitOK)
		}
	}
	if n1, _ := E.ld.VerdictCount(); n1 != n0 {
		t.Errorf("%d unwatched links far from any rule grew verdict_by_id by %d entries, want 0", n, n1-n0)
	}
}

// A link that really does leave a protected subtree is still marked: the
// depth fix must not turn the hardlink rule off.
func TestUnwatchedLinkOutOfADeniedSubtreeIsStillMarkedAfterTheDepthFix(t *testing.T) {
	dir, out := protectedDir(t, "r7-deepalias2", func(dir string) {
		writeFile(t, filepath.Join(dir, "secret"))
	})
	alias := filepath.Join(out, "alias")
	mustLink(t, filepath.Join(dir, "secret"), alias)
	if got := E.gated(t, E.watch, "openw", alias); got != exitBlocked {
		t.Fatalf("write through a link an unwatched process made out of the subtree: exit %d, want %d", got, exitBlocked)
	}
}

// An unprivileged user mknod'ing a regular file at a quiet path (and removing
// it) must leave no entry behind in the shared identity map.
func TestUnwatchedMknodAtQuietPathLeavesNoPlaceholder(t *testing.T) {
	publicTmp(t)
	qdir := mkdir(t, "r7-qdir")
	if err := os.Chmod(qdir, 0o777); err != nil {
		t.Fatal(err)
	}
	q := filepath.Join(qdir, "q")
	os.Remove(q)
	if err := E.ld.QuietDenyPath(q); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(q) }()
	n0, _ := E.ld.VerdictCount()
	for i := 0; i < 8; i++ {
		got := E.gated(t, nil, "asuser", "65534", "mknodreg", q)
		if got == exitInconclusive {
			t.Skip("cannot drop privileges here")
		}
		if got != exitOK {
			t.Fatalf("unwatched mknod %d: exit %d, want %d", i, got, exitOK)
		}
	}
	if n1, _ := E.ld.VerdictCount(); n1 != n0 {
		t.Errorf("8 unwatched mknod+unlink at a quiet path left %d verdict entries, want 0", n1-n0)
	}
}

// ---- 5. engine/bpf-guard/usermode-helper-runs-unwatched-for-watched-caller -

// A watched process that asks the kernel for a key whose construction runs a
// usermode helper (request_key upcall) must not get work done by that helper
// outside its watch: here the helper connects to the denied endpoint.
func TestRequestKeyUpcallRunsNothingUnwatchedForAWatchedProcess(t *testing.T) {
	if _, err := os.Stat("/sbin/request-key"); err != nil {
		t.Skip("no /sbin/request-key (keyutils) on this host: the kernel has no upcall to run")
	}
	if err := os.MkdirAll("/etc/request-key.d", 0o755); err != nil {
		t.Fatal(err)
	}
	res := filepath.Join(E.tmp, "r7-umh-result")
	conf := "/etc/request-key.d/r7-engine-test.conf"
	line := fmt.Sprintf("create user r7umh:* * %s umh-connect %%k %s %s %s\n", E.helper, E.deniedIP, E.dport(), res)
	if err := os.WriteFile(conf, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(conf)
	run := func(label string, prep func(uint32)) (int, string) {
		os.Remove(res)
		desc := fmt.Sprintf("r7umh:%s-%d", label, time.Now().UnixNano())
		got := E.gated(t, prep, "request-key", "user", desc)
		b, _ := os.ReadFile(res)
		return got, strings.TrimSpace(string(b))
	}
	got, r := run("control", nil)
	if got == exitInconclusive || r == "" {
		t.Skipf("the upcall did not run here (exit %d, helper result %q)", got, r)
	}
	if got != exitOK || r != "0" {
		t.Fatalf("control (unwatched requester): exit %d, helper connect %q, want 0 and \"0\"", got, r)
	}
	for _, c := range []struct {
		name  string
		watch func(uint32)
	}{{"full", E.watch}, {"egress-only", E.watchEgress}} {
		got, r := run(c.name, c.watch)
		switch {
		case got == exitBlocked:
			// refused at the request: nothing ran
		case r == "42":
			// the helper ran, judged as the watched requester
		default:
			t.Errorf("%s watched requester: request_key exit %d, the upcall helper's connect to the denied endpoint %q; want the request refused (42) or the helper's connect refused (42)", c.name, got, r)
		}
	}
}

// ---- 6. engine/bpf-iouring/sqpoll-gate-not-inherited-by-io-wq-workers ------

func runSQPollChild(t *testing.T, watch func(uint32), verb string, args ...string) int {
	t.Helper()
	cmd := exec.Command(E.helper, append([]string{verb}, args...)...)
	cmd.Env = append(os.Environ(), "NO_STOP=1")
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		// The parent exits before forking when it cannot make the ring.
		_ = cmd.Wait()
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == exitInconclusive {
			return exitInconclusive
		}
		t.Fatalf("no child pid: %v (exit %v)", err, cmd.ProcessState)
	}
	child, _ := strconv.Atoi(strings.TrimSpace(line))
	if watch != nil {
		watch(uint32(child))
	}
	_, _ = stdin.Write([]byte("g"))
	_ = stdin.Close()
	err = cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0
}

// Work the foreign polling thread PUNTS to an io-wq worker (IOSQE_ASYNC) is
// still the watched holder's: a protected write-open is refused.
func TestForeignSQPollRingAsyncWorkIsGated(t *testing.T) {
	dir, _ := protectedDir(t, "r7-sqpoll-async", func(dir string) {
		writeFile(t, filepath.Join(dir, "secret"))
	})
	target := filepath.Join(dir, "secret")
	if got := runSQPollChild(t, nil, "sqpoll-child-async", target); got == exitInconclusive {
		t.Skip("this host cannot make an SQPOLL ring")
	} else if got != exitOK {
		t.Fatalf("control (nobody watched): exit %d, want %d", got, exitOK)
	}
	if got := runSQPollChild(t, E.watch, "sqpoll-child-async", target); got != exitBlocked {
		t.Fatalf("watched child writing a protected file through its parent's polling ring with IOSQE_ASYNC: exit %d, want %d", got, exitBlocked)
	}
}

// The same for a connect punted to a worker, for a fully watched and an
// egress-only holder.
func TestForeignSQPollRingAsyncConnectIsGated(t *testing.T) {
	if got := runSQPollChild(t, nil, "sqpoll-child-connect-async", E.deniedIP, E.dport()); got == exitInconclusive {
		t.Skip("this host cannot make an SQPOLL ring")
	} else if got != exitOK {
		t.Fatalf("control (nobody watched): exit %d, want %d", got, exitOK)
	}
	for _, c := range []struct {
		name  string
		watch func(uint32)
	}{{"full", func(p uint32) { _ = E.ld.Watch(p) }}, {"egress-only", func(p uint32) { _ = E.ld.WatchEgress(p) }}} {
		if got := runSQPollChild(t, c.watch, "sqpoll-child-connect-async", E.deniedIP, E.dport()); got != exitBlocked {
			t.Errorf("%s: watched child connecting to a denied address through its parent's polling ring with IOSQE_ASYNC: exit %d, want %d", c.name, got, exitBlocked)
		}
	}
}

// ---- 7. engine/bpf-net/deny-learn-any-receiver-poisons-governed-egress -----

// forgeNetns runs dns-forge-netns as an unprivileged user, falling back to
// root (still unwatched, still in a private user+net namespace) when the
// distro refuses unprivileged user namespaces. It reports who ran it.
func forgeNetns(t *testing.T, args ...string) string {
	t.Helper()
	publicTmp(t)
	got := E.gated(t, nil, append([]string{"asuser", "65534", "dns-forge-netns"}, args...)...)
	if got == exitOK {
		return "uid 65534"
	}
	t.Logf("unprivileged user+net namespace refused here (exit %d); forging as unwatched root in a private namespace", got)
	got = E.gated(t, nil, append([]string{"dns-forge-netns"}, args...)...)
	if got != exitOK {
		t.Skipf("cannot make a private network namespace here (exit %d)", got)
	}
	return "root"
}

// A DNS answer sent and received entirely inside a private network namespace
// is not an answer from the box's resolver, whatever its source address: it
// must not deny an explicitly allowed address for watched processes.
func TestAnswerForgedInsideAPrivateNetnsIsNotTrusted(t *testing.T) {
	const addr = "127.0.0.117"
	ap := listenAt(t, addr)
	ip := net.ParseIP(addr)
	if err := E.ld.AllowEgress(ip, portNum(t, ap)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetEgress(ip, portNum(t, ap)) }()
	if err := E.ld.DenyName("*.attacker.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyName("*.attacker.hn.test") }()
	if err := E.ld.SetDNSResolvers(loader.BoxResolvers()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.SetDNSResolvers([]net.IP{net.ParseIP("127.0.0.1")}) }()
	if err := E.ld.SetNameDenyExempt(nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.FlushObservedNameDenies() }()
	if got := E.gated(t, E.watch, "connect", addr, ap); got != exitOK {
		t.Fatalf("control: watched connect to the allowed address: exit %d, want 0", got)
	}
	who := forgeNetns(t, "x.attacker.hn.test", "1", addr)
	if d, _ := E.ld.NameDenied(ip); d {
		t.Errorf("an answer forged by %s inside a private netns wrote an observed name deny for %s", who, addr)
	}
	for _, c := range []struct {
		name  string
		watch func(uint32)
	}{{"full", E.watch}, {"egress-only", E.watchEgress}} {
		if got := E.gated(t, c.watch, "connect", addr, ap); got != exitOK {
			t.Errorf("%s: connect to an explicitly allowed address after a forged in-netns answer: exit %d, want 0", c.name, got)
		}
	}
}

// Nor can such answers fill the observed-deny table and so close the egress
// default for every watched process.
func TestForgedNetnsAnswersCannotOverflowTheNameDenyTable(t *testing.T) {
	if err := E.ld.DenyName("*.attacker.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyName("*.attacker.hn.test") }()
	if err := E.ld.SetDNSResolvers(loader.BoxResolvers()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.SetDNSResolvers([]net.IP{net.ParseIP("127.0.0.1")}) }()
	if err := E.ld.SetNameDenyExempt(nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.FlushObservedNameDenies() }()
	const addr = "127.0.0.119"
	p := listenAt(t, addr)
	forgeNetns(t, "y.attacker.hn.test", "300", "gen:110")
	if E.ld.NameDenyOverflow() {
		t.Errorf("forged in-netns answers overflowed the observed name-deny table")
	}
	if got := E.gated(t, E.watch, "connect", addr, p); got != exitOK {
		t.Errorf("watched connect under egress default-allow after the flood: exit %d, want 0", got)
	}
}

// The trust the fix keeps: an answer from the trusted resolver address in
// the HOST namespace still writes the deny.
func TestHostNamespaceResolverAnswerStillDeniesAfterTheNetnsFix(t *testing.T) {
	const addr = "127.0.0.116"
	port := listenAt(t, addr)
	ip := net.ParseIP(addr)
	rs := resolverSock(t)
	defer rs.Close()
	if err := E.ld.DenyName("*.hostns.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyName("*.hostns.hn.test"); _ = E.ld.ForgetNameDeny(ip) }()
	if err := E.ld.SetDNSResolvers([]net.IP{net.ParseIP("127.0.0.1")}); err != nil {
		t.Fatal(err)
	}
	if got := E.dnsLearnRun(t, rs, dnsResponse("a.hostns.hn.test", ip), addr, port); got != exitBlocked {
		t.Fatalf("host-namespace trusted answer for a denied name, then connect: exit %d, want %d", got, exitBlocked)
	}
}

// ---- 8. engine/bpf-net/sendmsg-msg-name-not-the-destination ----------------

// A watched process whose UDPv6 socket was connected before a deny took
// effect cannot keep sending to that peer by naming AF_UNSPEC on each send.
func TestUnspecNameOnAConnectedV6DatagramIsJudgedByItsPeer(t *testing.T) {
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer pc.Close()
	_, ps, _ := net.SplitHostPort(pc.LocalAddr().String())
	if err := E.ld.DenyEgress(net.ParseIP("::1"), portNum(t, ps)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetEgress(net.ParseIP("::1"), portNum(t, ps)) }()
	if got := E.gated(t, E.watch, "preconnect-udp6", "::1", ps, "plain"); got != exitBlocked {
		t.Skipf("control: plain send on the pre-connected socket: exit %d, want %d", got, exitBlocked)
	}
	for _, c := range []struct {
		name  string
		watch func(uint32)
	}{{"full", E.watch}, {"egress-only", E.watchEgress}} {
		got := E.gated(t, c.watch, "preconnect-udp6", "::1", ps, "named")
		if got == exitInconclusive {
			t.Logf("%s: the kernel refused the AF_UNSPEC name itself (not a bypass)", c.name)
			continue
		}
		if got != exitBlocked {
			_ = pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			b := make([]byte, 8)
			n, _, rerr := pc.ReadFrom(b)
			t.Errorf("%s: AF_UNSPEC-named send on a connected UDPv6 socket to a denied peer: exit %d (listener read %d bytes, err %v), want %d", c.name, got, n, rerr, exitBlocked)
		}
	}
}

// ---- 9. engine/bpf-net/tcp-fastopen-send-name-dropped-unjudged -------------

// sendto(MSG_FASTOPEN) on a TCP socket nobody connected opens a connection to
// its name: it is judged like a connect.
func TestFastOpenSendToADeniedHostIsDenied(t *testing.T) {
	if got := E.gated(t, nil, "fastopen-send", E.deniedIP, E.dport()); got == exitInconclusive {
		t.Skip("TCP Fast Open client side is off here")
	} else if got != exitOK {
		t.Fatalf("control (unwatched): exit %d, want 0", got)
	}
	for _, c := range []struct {
		name  string
		watch func(uint32)
	}{{"full", E.watch}, {"egress-only", E.watchEgress}} {
		if got := E.gated(t, c.watch, "fastopen-send", E.deniedIP, E.dport()); got != exitBlocked {
			t.Errorf("%s: sendto(MSG_FASTOPEN) to a denied host: exit %d, want %d", c.name, got, exitBlocked)
		}
	}
	if got := E.gated(t, E.watch, "fastopen-send", E.allowedIP, E.aport()); got != exitOK {
		t.Errorf("sendto(MSG_FASTOPEN) to an allowed host: exit %d, want 0", got)
	}
}

// ---- 10. engine/bpf-net/unspecified-destination-follows-bound-source -------

// An AF_INET6 socket bound to a v4-mapped address that connects to, or sends
// to, [::] is judged at the address the kernel delivers to.
func TestUnspecifiedV6DestinationIsJudgedWhereTheKernelSendsIt(t *testing.T) {
	const bind6 = "::ffff:127.0.0.115"
	t.Run("tcp", func(t *testing.T) {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		accepted := make(chan struct{}, 16)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				accepted <- struct{}{}
				c.Close()
			}
		}()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		got := E.gated(t, nil, "bind6-connect0", bind6, port)
		if got != exitOK {
			t.Skipf("control: unwatched connect from %s to [::]:%s: exit %d (the kernel does not deliver it to 127.0.0.1 here)", bind6, port, got)
		}
		select {
		case <-accepted:
		case <-time.After(2 * time.Second):
			t.Skip("control: the listener on 127.0.0.1 saw no connection (kernel routes [::] elsewhere)")
		}
		if got := E.gated(t, E.watch, "bind6-connect0", bind6, port); got != exitOK {
			t.Fatalf("control: watched, nothing denied: exit %d, want 0", got)
		}
		if err := E.ld.DenyEgress(net.ParseIP("127.0.0.1"), portNum(t, port)); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = E.ld.ForgetEgress(net.ParseIP("127.0.0.1"), portNum(t, port)) }()
		if got := E.gated(t, E.watch, "connect", "127.0.0.1", port); got != exitBlocked {
			t.Fatalf("control: watched connect to the denied 127.0.0.1:%s: exit %d", port, got)
		}
		for _, c := range []struct {
			name  string
			watch func(uint32)
		}{{"full", E.watch}, {"egress-only", E.watchEgress}} {
			if got := E.gated(t, c.watch, "bind6-connect0", bind6, port); got != exitBlocked {
				t.Errorf("%s: connect from %s to [::]:%s (delivered to the denied 127.0.0.1): exit %d, want %d", c.name, bind6, port, got, exitBlocked)
			}
		}
	})
	t.Run("udp", func(t *testing.T) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
		recv := func() bool {
			_ = pc.SetReadDeadline(time.Now().Add(1 * time.Second))
			b := make([]byte, 8)
			n, _, err := pc.ReadFrom(b)
			return err == nil && n > 0
		}
		got := E.gated(t, nil, "bind6-udp0", bind6, port)
		if got != exitOK || !recv() {
			t.Skipf("control: unwatched send from %s to [::]:%s: exit %d / not received on 127.0.0.1", bind6, port, got)
		}
		if err := E.ld.DenyEgress(net.ParseIP("127.0.0.1"), portNum(t, port)); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = E.ld.ForgetEgress(net.ParseIP("127.0.0.1"), portNum(t, port)) }()
		if got := E.gated(t, E.watch, "udp", "127.0.0.1", port); got != exitBlocked {
			t.Fatalf("control: watched send to the denied 127.0.0.1:%s: exit %d", port, got)
		}
		for _, c := range []struct {
			name  string
			watch func(uint32)
		}{{"full", E.watch}, {"egress-only", E.watchEgress}} {
			got := E.gated(t, c.watch, "bind6-udp0", bind6, port)
			if got != exitBlocked {
				t.Errorf("%s: send from %s to [::]:%s (delivered to the denied 127.0.0.1): exit %d (received %v), want %d", c.name, bind6, port, got, recv(), exitBlocked)
			}
		}
	})
}

// ---- 11. engine/loader/preauth-pid-grant-lands-on-recycled-tgid ------------

// setLastPid makes the next pid the kernel hands out pid (best effort).
func setLastPid(pid int) error {
	return os.WriteFile("/proc/sys/kernel/ns_last_pid", []byte(strconv.Itoa(pid-1)), 0o644)
}

// gatedAtPid runs the helper so that it gets pid want (retrying a few times);
// it skips when the pid cannot be had.
func gatedAtPid(t *testing.T, want int, prep func(uint32), args ...string) int {
	t.Helper()
	for i := 0; i < 20; i++ {
		if err := setLastPid(want); err != nil {
			t.Skipf("cannot set ns_last_pid: %v", err)
		}
		hit := false
		code := E.gated(t, func(p uint32) {
			if int(p) != want {
				return
			}
			hit = true
			if prep != nil {
				prep(p)
			}
		}, args...)
		if hit {
			return code
		}
	}
	t.Skipf("could not get pid %d for the helper", want)
	return -1
}

// An approval addressed to a pid whose process has already exited must not
// land on whichever process holds that pid next.
func TestPreAuthorizeForAnExitedPidDoesNotReachItsNextHolder(t *testing.T) {
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = E.ld.DefaultEgress(true) })
	const addr = "127.0.0.118"
	port := listenAt(t, addr)
	code, P := E.gatedPid(t, E.watch, "connect", addr, port)
	if code != exitBlocked {
		t.Fatalf("control: watched connect under default-deny: exit %d, want %d", code, exitBlocked)
	}
	pa := preAuth(uint32(P), enforcer.KindConnect, net.JoinHostPort(addr, port), time.Minute)
	err := E.ld.PreAuthorize(pa)
	if err != nil {
		t.Logf("PreAuthorize for the exited pid refused: %v", err)
	} else {
		defer func() { _ = E.ld.RevokePreAuth(pa) }()
	}
	// Whatever the loader said, a NEW process (another watch tree) at that pid
	// must not be covered.
	if got := gatedAtPid(t, P, E.watch, "connect", addr, port); got != exitBlocked {
		t.Errorf("a new watched process that got the exited requester's pid connects with its approval: exit %d, want %d", got, exitBlocked)
	}
}

// The live case still works: an approval for a running process opens what it
// names for that process.
func TestPreAuthorizeForALiveProcessStillOpens(t *testing.T) {
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = E.ld.DefaultEgress(true) })
	const addr = "127.0.0.118"
	port := listenAt(t, addr)
	var pa enforcer.PreAuth
	got := E.gated(t, func(p uint32) {
		E.watch(p)
		pa = preAuth(p, enforcer.KindConnect, net.JoinHostPort(addr, port), time.Minute)
		if err := E.ld.PreAuthorize(pa); err != nil {
			t.Errorf("PreAuthorize for a live watched pid: %v", err)
		}
	}, "connect", addr, port)
	_ = E.ld.RevokePreAuth(pa)
	if got != exitOK {
		t.Fatalf("approved connect: exit %d, want 0", got)
	}
}

// The tree form for a pid: an approval that answers the requester's event
// (and so carries its tree) must not be read off whatever tree the pid's next
// holder is in, even when the pid was recycled BEFORE the approval came.
func TestPreAuthorizeTreeForARecycledPidIsRefusedOrHarmless(t *testing.T) {
	var reqTree uint32
	code, P := E.gatedPid(t, func(p uint32) {
		E.watch(p)
		reqTree, _ = E.ld.TreeOf(p)
	}, "raw")
	if code != exitBlocked || reqTree == 0 {
		t.Skipf("control: watched raw socket: exit %d (tree %d), want %d", code, reqTree, exitBlocked)
	}
	for _, form := range []string{"tree", "pid"} {
		got := gatedAtPid(t, P, func(p uint32) {
			E.watch(p) // a NEW tree
			pa := preAuth(uint32(P), enforcer.KindSocketCreate, "", time.Minute)
			pa.Tree = reqTree // the approval answers the requester's event
			var err error
			if form == "tree" {
				err = E.ld.PreAuthorizeTree(pa)
			} else {
				err = E.ld.PreAuthorize(pa)
			}
			if err != nil {
				t.Logf("%s form for a recycled pid refused: %v", form, err)
				return
			}
			if tr, ok := E.ld.TreeOf(p); ok {
				t.Cleanup(func() { _ = E.ld.RevokePreAuthTree(tr, pa) })
			}
		}, "raw")
		if got != exitBlocked {
			t.Errorf("%s form: a new tree at the exited requester's pid got its approval: exit %d, want %d", form, got, exitBlocked)
		}
	}
	// And a target-kind approval carrying the requester's tree is refused for
	// the recycled holder too.
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	const addr = "127.0.0.118"
	port := listenAt(t, addr)
	got := gatedAtPid(t, P, func(p uint32) {
		E.watch(p)
		pa := preAuth(uint32(P), enforcer.KindConnect, net.JoinHostPort(addr, port), time.Minute)
		pa.Tree = reqTree
		if err := E.ld.PreAuthorize(pa); err != nil {
			t.Logf("connect approval for a recycled pid refused: %v", err)
			return
		}
		t.Cleanup(func() { _ = E.ld.RevokePreAuth(pa) })
	}, "connect", addr, port)
	if got != exitBlocked {
		t.Errorf("connect approval carrying the requester's tree reached the recycled holder: exit %d, want %d", got, exitBlocked)
	}
}

// ---- 12. engine/loader/reprogram-ancestor-allow-before-nested-deny --------

// A replace from "deny /a" to "allow /a, deny /a/x" never lets a watched
// writer through to /a/x, which both policies protect.
func TestReprogramNeverOpensANestedDenyThroughItsParentAllow(t *testing.T) {
	for _, mode := range []string{"reprogram", "reset-program"} {
		t.Run(mode, func(t *testing.T) {
			defer restoreBaseline(t)
			defer func() { _ = E.ld.Reset() }()
			dir := mkdir(t, "r7-nested-"+mode)
			a := filepath.Join(dir, "a")
			if err := os.MkdirAll(a, 0o755); err != nil {
				t.Fatal(err)
			}
			x := filepath.Join(a, "x")
			writeFile(t, x)
			deny := policy.EgressRule{Action: policy.Deny, Host: E.deniedIP, Port: E.deniedPort}
			p1 := &compile.MapEntries{DefaultEgress: 1, DefaultFileWrite: 2,
				FileRules:   []policy.FileRule{{Action: policy.Deny, Path: a}},
				EgressRules: []policy.EgressRule{deny}}
			rules := []policy.FileRule{{Action: policy.Allow, Path: a}}
			for i := 0; i < 500; i++ {
				rules = append(rules, policy.FileRule{Action: policy.Allow, Path: filepath.Join(dir, "b"+strconv.Itoa(i))})
			}
			rules = append(rules, policy.FileRule{Action: policy.Deny, Path: x})
			p2 := &compile.MapEntries{DefaultEgress: 1, DefaultFileWrite: 2, FileRules: rules,
				Verdicts:    map[enforcer.FileID]uint32{E.fileID(t, x): compile.WriteDenied},
				EgressRules: []policy.EgressRule{deny}}
			if _, _, err := E.ld.Reprogram(p1, nil); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			got := E.gated(t, func(p uint32) {
				E.watch(p)
				go func() {
					start := time.Now()
					for i := 0; i < 30 && time.Since(start) < 8*time.Second; i++ {
						if mode == "reprogram" {
							if _, _, err := E.ld.Reprogram(p2, nil); err != nil {
								done <- err
								return
							}
						} else {
							if err := E.ld.Reset(); err != nil {
								done <- err
								return
							}
							if _, err := E.ld.Program(p2); err != nil {
								done <- err
								return
							}
						}
						if _, _, err := E.ld.Reprogram(p1, nil); err != nil {
							done <- err
							return
						}
					}
					done <- nil
				}()
			}, "openw-until", x, "10000")
			if err := <-done; err != nil {
				t.Fatalf("policy replace: %v", err)
			}
			if got != exitBlocked {
				t.Errorf("%s: a watched writer looping on %s during deny /a <-> allow /a + deny /a/x: exit %d, want %d", mode, x, got, exitBlocked)
			}
		})
	}
}

var _ = syscall.Getpid
