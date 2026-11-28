//go:build linux && integration

package integration

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/loader"
)

// ---- round 5: the engine's own open items ----------------------------------

// protectedDir makes a fresh directory under the test tree and puts a write
// deny on it, with writes default-ALLOW so that only the deny (and what follows
// the inode out of it) can refuse anything. Everything is undone at cleanup.
func protectedDir(t *testing.T, name string, prep func(dir string)) (dir, outside string) {
	t.Helper()
	dir = filepath.Join(E.tmp, name+"-prot")
	outside = filepath.Join(E.tmp, name+"-out")
	for _, d := range []string{dir, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatal(err)
	}
	if prep != nil {
		prep(dir)
	}
	if err := E.ld.DenyPathWrites(dir); err != nil {
		t.Fatalf("DenyPathWrites: %v", err)
	}
	t.Cleanup(func() {
		_ = E.ld.ForgetPath(dir)
		_ = E.ld.DefaultFileWrite(false)
	})
	return dir, outside
}

func writeFile(t *testing.T, p string) {
	t.Helper()
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustLink(t *testing.T, oldp, newp string) {
	t.Helper()
	if err := os.Link(oldp, newp); err != nil {
		t.Fatalf("link %s -> %s: %v", newp, oldp, err)
	}
}

// A file of a protected subtree that already had a second name outside it
// when the rule was made must not be writable through that name.
func TestHardlinkMadeBeforeADenyRuleIsNotAWayAroundIt(t *testing.T) {
	var alias string
	dir, _ := protectedDir(t, "r5-prelink", func(dir string) {
		f := filepath.Join(dir, "secret")
		writeFile(t, f)
		alias = filepath.Join(E.tmp, "r5-prelink-out", "alias")
		mustLink(t, f, alias)
	})
	if got := E.gated(t, E.watch, "openw", filepath.Join(dir, "secret")); got != exitBlocked {
		t.Fatalf("the protected name itself: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "openw", alias); got != exitBlocked {
		t.Fatalf("write through a link made before the rule: exit %d, want %d (the rule follows the file)", got, exitBlocked)
	}
	// Taking the rule away lifts what its scan marked.
	if err := E.ld.ForgetPath(dir); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "openw", alias); got != exitOK {
		t.Fatalf("after the rule is gone: exit %d, want %d (the scan's mark must be lifted)", got, exitOK)
	}
}

// A hardlink an UNWATCHED process makes out of a protected subtree after the
// rule exists must not give the protected file a writable name.
func TestHardlinkOutOfADeniedSubtreeByAnUnwatchedProcessIsMarked(t *testing.T) {
	dir, out := protectedDir(t, "r5-linkout", func(dir string) {
		writeFile(t, filepath.Join(dir, "secret"))
	})
	alias := filepath.Join(out, "alias")
	mustLink(t, filepath.Join(dir, "secret"), alias) // this test process is unwatched
	if got := E.gated(t, E.watch, "openw", alias); got != exitBlocked {
		t.Fatalf("write through a link an unwatched process made out of the subtree: exit %d, want %d", got, exitBlocked)
	}
}

// And INTO it: a file outside that gains a protected name must not stay
// writable through its old one.
func TestHardlinkIntoADeniedSubtreeByAnUnwatchedProcessIsMarked(t *testing.T) {
	dir, out := protectedDir(t, "r5-linkin", nil)
	orig := filepath.Join(out, "plain")
	writeFile(t, orig)
	mustLink(t, orig, filepath.Join(dir, "planted"))
	if got := E.gated(t, E.watch, "openw", orig); got != exitBlocked {
		t.Fatalf("write through the outside name of a file linked into the subtree: exit %d, want %d", got, exitBlocked)
	}
}

// Deeper than one level, and through a directory the rule names only as an
// ancestor: the walk up the tree finds the rule's root.
func TestHardlinkOutOfANestedDirectoryOfADeniedSubtreeIsMarked(t *testing.T) {
	dir, out := protectedDir(t, "r5-nested", func(dir string) {
		deep := filepath.Join(dir, "a", "b", "c")
		if err := os.MkdirAll(deep, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(deep, "secret"))
	})
	alias := filepath.Join(out, "alias")
	mustLink(t, filepath.Join(dir, "a", "b", "c", "secret"), alias)
	if got := E.gated(t, E.watch, "openw", alias); got != exitBlocked {
		t.Fatalf("write through a link out of a nested directory: exit %d, want %d", got, exitBlocked)
	}
}

// Linked files that have nothing to do with any deny rule stay writable: the
// marks are for links that touch a protected subtree, not for every hardlink.
func TestHardlinksAwayFromAnyDenyRuleStayWritable(t *testing.T) {
	_, out := protectedDir(t, "r5-unrelated", func(dir string) {
		writeFile(t, filepath.Join(dir, "secret"))
	})
	a := filepath.Join(out, "a")
	writeFile(t, a)
	mustLink(t, a, filepath.Join(out, "b"))
	if got := E.gated(t, E.watch, "openw", a); got != exitOK {
		t.Fatalf("write to a linked file outside any rule: exit %d, want %d", got, exitOK)
	}
}

// ---- policy generation: a repeat after a policy change is a new event -------

func TestRepeatRightAfterAPolicyChangeIsANewEvent(t *testing.T) {
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatal(err)
	}
	f := E.dataFile(t, "r5-gen.txt", "x")
	r3, w3, _ := os.Pipe() // helper reads fd 3
	r4, w4, _ := os.Pipe() // helper writes fd 4
	defer r3.Close()
	defer w4.Close()
	gen0 := E.ld.PolicyGeneration()
	changed := make(chan error, 1)
	go func() {
		b := make([]byte, 1)
		if _, err := r4.Read(b); err != nil {
			changed <- err
			return
		}
		// Any policy write by the engine: an unrelated allow.
		err := E.ld.AllowPathWrites(filepath.Join(E.tmp, "r5-gen-unrelated"))
		changed <- err
		_, _ = w3.Write([]byte("g"))
		w3.Close()
	}()
	var pid int
	code := E.gatedFiles(t, func(p uint32) { pid = int(p); E.watch(p) }, []*os.File{r3, w4},
		"openw-n-wait", f, fmtInt(burst), "4")
	r4.Close()
	if err := <-changed; err != nil {
		t.Fatalf("policy change: %v", err)
	}
	defer func() { _ = E.ld.ForgetPath(filepath.Join(E.tmp, "r5-gen-unrelated")) }()
	if code != exitBlocked {
		t.Fatalf("exit %d, want %d", code, exitBlocked)
	}
	if E.ld.PolicyGeneration() == gen0 {
		t.Fatalf("PolicyGeneration did not move on a policy write")
	}
	if got := targetEvents(pid, f); len(got) != burst+4 {
		t.Fatalf("%d identical denials, then a policy change, then 4 more inside one window: %d events, want %d (the 4 after the change are new decisions)", burst, len(got), burst+4)
	}
}

// Without a policy change the same sequence still folds: the generation is
// not something an unprivileged process can move.
func TestRepeatWithoutAPolicyChangeStillFolds(t *testing.T) {
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatal(err)
	}
	f := E.dataFile(t, "r5-nogen.txt", "x")
	r3, w3, _ := os.Pipe()
	r4, w4, _ := os.Pipe()
	defer r3.Close()
	defer w4.Close()
	go func() {
		b := make([]byte, 1)
		_, _ = r4.Read(b)
		_, _ = w3.Write([]byte("g"))
		w3.Close()
	}()
	var pid int
	code := E.gatedFiles(t, func(p uint32) { pid = int(p); E.watch(p) }, []*os.File{r3, w4},
		"openw-n-wait", f, fmtInt(burst), "4")
	r4.Close()
	if code != exitBlocked {
		t.Fatalf("exit %d, want %d", code, exitBlocked)
	}
	if got := targetEvents(pid, f); len(got) != burst {
		t.Fatalf("%d+4 identical denials in one window with no policy change: %d events, want %d", burst, len(got), burst)
	}
}

// ---- event budget: a flood of DIFFERENT events ------------------------------

func withEventBudget(t *testing.T, burst, rate uint64) {
	t.Helper()
	if err := E.ld.SetEventBudget(burst, rate); err != nil {
		t.Fatalf("SetEventBudget: %v", err)
	}
	t.Cleanup(func() {
		_ = E.ld.SetEventBudget(loader.DefaultEventBudgetBurst, loader.DefaultEventBudgetRate)
	})
}

func TestDistinctEventFloodIsBudgetedAndReportedAsAGap(t *testing.T) {
	const (
		b    = 64
		rate = 32
		n    = 2000
	)
	withEventBudget(t, b, rate)
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(E.tmp, "r5-flood-")
	for i := 0; i < n; i++ {
		writeFile(t, prefix+strconv.Itoa(i))
	}
	last := E.dataFile(t, "r5-flood-last", "x")
	th0 := E.ld.Throttled()
	start := time.Now()
	code, pid := E.gatedPid(t, E.watch, "openw-distinct", prefix, fmtInt(n), "300", last)
	elapsed := time.Since(start)
	if code != exitBlocked {
		t.Fatalf("the last write-open: exit %d, want %d (a verdict never depends on the budget)", code, exitBlocked)
	}
	settle()
	written := eventsFor(pid, func(ev *enforcer.Event) bool {
		return ev.Kind == enforcer.KindFileWrite && strings.HasPrefix(ev.Target, prefix)
	})
	limit := b + int(rate*elapsed.Seconds()) + 8
	if len(written) > limit {
		t.Fatalf("%d different denials produced %d records, want at most %d (burst %d + %d/s over %v)", n, len(written), limit, b, rate, elapsed)
	}
	thr := E.ld.Throttled() - th0
	if thr == 0 {
		t.Fatalf("Throttled did not grow")
	}
	gaps := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindGap })
	var lost uint64
	for _, g := range gaps {
		lost += uint64(g.Num)
		if g.Tree == 0 {
			t.Errorf("a gap record has no tree")
		}
	}
	if lost != thr {
		t.Fatalf("gap records account for %d lost events, Throttled grew by %d: the record must say exactly what it lost", lost, thr)
	}
	if got := targetEvents(pid, last); len(got) != 1 {
		t.Fatalf("the source's next event after the pause: %d records, want 1 (the gap is reported before it)", len(got))
	}
}

func TestOneTreesFloodDoesNotSpendAnotherTreesBudget(t *testing.T) {
	withEventBudget(t, 64, 32)
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(E.tmp, "r5-flood2-")
	for i := 0; i < 1000; i++ {
		writeFile(t, prefix+strconv.Itoa(i))
	}
	if code, _ := E.gatedPid(t, E.watch, "openw-distinct", prefix, "1000", "0", E.dataFile(t, "r5-flood2-x", "x")); code != exitBlocked {
		t.Fatalf("flooder exit %d", code)
	}
	other := E.dataFile(t, "r5-other-tree", "x")
	code, pid := E.gatedPid(t, E.watch, "openw", other)
	if code != exitBlocked {
		t.Fatalf("other tree exit %d", code)
	}
	if got := targetEvents(pid, other); len(got) != 1 {
		t.Fatalf("another tree's denial right after a flood: %d records, want 1", len(got))
	}
}

func TestEventBudgetOffWritesEveryEvent(t *testing.T) {
	withEventBudget(t, 0, 0)
	if err := E.ld.DefaultFileWrite(false); err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(E.tmp, "r5-off-")
	const n = 300
	for i := 0; i < n; i++ {
		writeFile(t, prefix+strconv.Itoa(i))
	}
	th0 := E.ld.Throttled()
	_, pid := E.gatedPid(t, E.watch, "openw-distinct", prefix, fmtInt(n), "0", E.dataFile(t, "r5-offlast", "x"))
	settle()
	got := eventsFor(pid, func(ev *enforcer.Event) bool {
		return ev.Kind == enforcer.KindFileWrite && strings.HasPrefix(ev.Target, prefix)
	})
	if len(got) != n {
		t.Fatalf("budget off: %d records for %d different denials, want all", len(got), n)
	}
	if E.ld.Throttled() != th0 {
		t.Fatalf("budget off: Throttled moved")
	}
}

func TestEventBudgetRefusesValuesTheKernelWouldClamp(t *testing.T) {
	if err := E.ld.SetEventBudget(2000000, 10); err == nil {
		t.Fatal("a burst above the kernel's ceiling was accepted")
	}
	if err := E.ld.SetEventBudget(10, 2000000000); err == nil {
		t.Fatal("a rate above the kernel's ceiling was accepted")
	}
}

// ---- io_uring SQPOLL rings made by an unwatched process ---------------------

// TestForeignSQPollRingHeldWhenWatchedIsGated: an unwatched parent makes an
// SQPOLL ring and forks; the child (watched after the fork) write-opens a
// protected file through the ring. The open runs on the PARENT's polling
// thread; it must still be judged as the watched child's.
func TestForeignSQPollRingHeldWhenWatchedIsGated(t *testing.T) {
	dir, _ := protectedDir(t, "r5-sqpoll", func(dir string) {
		writeFile(t, filepath.Join(dir, "secret"))
	})
	target := filepath.Join(dir, "secret")

	run := func(watchChild bool) int {
		cmd := exec.Command(E.helper, "sqpoll-child", target)
		cmd.Env = append(os.Environ(), "NO_STOP=1")
		stdin, _ := cmd.StdinPipe()
		stdout, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("no child pid: %v", err)
		}
		child, _ := strconv.Atoi(strings.TrimSpace(line))
		if watchChild {
			if err := E.ld.Watch(uint32(child)); err != nil {
				t.Fatalf("Watch child: %v", err)
			}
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
	if got := run(false); got == exitInconclusive {
		t.Skip("this host cannot make an SQPOLL ring")
	} else if got != exitOK {
		t.Fatalf("control (nobody watched): exit %d, want %d", got, exitOK)
	}
	if got := run(true); got != exitBlocked {
		t.Fatalf("watched child writing a protected file through its parent's polling ring: exit %d, want %d", got, exitBlocked)
	}
}

// TestForeignSQPollRingOverASocketIsRefused: an unwatched process hands its
// SQPOLL ring to a watched one over a unix socket. Refused in enforce, for a
// fully watched and for an egress-only process (the ring can connect).
func TestForeignSQPollRingOverASocketIsRefused(t *testing.T) {
	if err := E.ld.DefaultFileWrite(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultFileWrite(false) }()
	for _, c := range []struct {
		name  string
		watch func(uint32)
	}{{"full", E.watch}, {"egress-only", E.watchEgress}} {
		t.Run(c.name, func(t *testing.T) {
			sock := filepath.Join(E.tmp, "r5-sq-"+c.name+".sock")
			srv := exec.Command(E.helper, "sqpoll-serve", sock)
			srv.Env = append(os.Environ(), "NO_STOP=1")
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
			for i := 0; i < 200; i++ {
				if _, err := os.Stat(sock); err == nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if _, err := os.Stat(sock); err != nil {
				if srv.ProcessState != nil && srv.ProcessState.ExitCode() == exitInconclusive {
					t.Skip("this host cannot make an SQPOLL ring")
				}
				t.Fatalf("server socket never appeared")
			}
			got := E.gated(t, c.watch, "fdrecv", sock)
			if got == exitInconclusive {
				// Newer kernels refuse to send an io_uring fd over
				// SCM_RIGHTS at all (scm_fp_copy); the sender then exits
				// INCONCLUSIVE and the receive hook is defense in depth.
				_ = srv.Wait()
				if srv.ProcessState != nil && srv.ProcessState.ExitCode() == exitInconclusive {
					t.Skip("this kernel refuses to pass io_uring fds over SCM_RIGHTS itself")
				}
			}
			if got != exitBlocked {
				t.Fatalf("%s: receiving another process's polling ring: exit %d, want %d", c.name, got, exitBlocked)
			}
		})
	}
}

// ---- btrfs: one identity per subvolume --------------------------------------

// btrfsFS makes a small loop-mounted btrfs with two subvolumes and returns the
// mount point. Skips when the host cannot.
func btrfsFS(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("mkfs.btrfs"); err != nil {
		t.Skip("no mkfs.btrfs")
	}
	if !E.ld.BtrfsIdentity() {
		t.Skip("the engine loaded without btrfs types (load the btrfs module first)")
	}
	img := filepath.Join(E.tmp, "r5-btrfs.img")
	mnt := filepath.Join(E.tmp, "r5-btrfs")
	if err := os.MkdirAll(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(img)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Truncate(300 << 20)
	f.Close()
	if out, err := exec.Command("mkfs.btrfs", "-q", "-f", img).CombinedOutput(); err != nil {
		t.Skipf("mkfs.btrfs: %v %s", err, out)
	}
	if out, err := exec.Command("mount", "-o", "loop", img, mnt).CombinedOutput(); err != nil {
		t.Skipf("mount: %v %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("umount", "-l", mnt).Run()
		_ = os.Remove(img)
	})
	for _, sv := range []string{"sv1", "sv2"} {
		if out, err := exec.Command("btrfs", "subvolume", "create", filepath.Join(mnt, sv)).CombinedOutput(); err != nil {
			t.Fatalf("subvolume create: %v %s", err, out)
		}
	}
	return mnt
}

// Two files in two subvolumes with the SAME inode number must be two
// identities, and a rule stat'ed in userspace must be the identity the kernel
// uses: a deny of one denies it, and only it.
func TestBtrfsSubvolumesAreSeparateIdentities(t *testing.T) {
	mnt := btrfsFS(t)
	a := filepath.Join(mnt, "sv1", "f")
	b := filepath.Join(mnt, "sv2", "f")
	writeFile(t, a)
	writeFile(t, b)
	var sa, sb syscall.Stat_t
	_ = syscall.Stat(a, &sa)
	_ = syscall.Stat(b, &sb)
	if sa.Ino != sb.Ino {
		t.Logf("note: inode numbers differ here (%d, %d); the collision case is not exercised", sa.Ino, sb.Ino)
	}
	ida, err := compile.StatResolver(a)
	if err != nil {
		t.Fatalf("StatResolver: %v", err)
	}
	idb, _ := compile.StatResolver(b)
	if ida == idb {
		t.Fatalf("two files in two subvolumes resolved to one identity %v", ida)
	}
	if err := E.ld.DenyBinary(a); err != nil {
		t.Fatalf("DenyBinary: %v", err)
	}
	defer func() { _ = E.ld.UndenyBinary(a) }()
	if got := E.gated(t, E.watch, "open", a); got != exitBlocked {
		t.Fatalf("open of the denied file on btrfs: exit %d, want %d (the kernel must key it as stat does)", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "open", b); got != exitOK {
		t.Fatalf("open of the same inode number in another subvolume: exit %d, want %d", got, exitOK)
	}
}

func TestBtrfsIdentityIsReported(t *testing.T) {
	t.Logf("BtrfsIdentity=%v", E.ld.BtrfsIdentity())
	if _, err := os.Stat("/sys/kernel/btf/btrfs"); err == nil && !E.ld.BtrfsIdentity() {
		t.Fatal("the btrfs module's BTF is present but the engine says it has no btrfs identity")
	}
	_ = fmt.Sprint()
}
