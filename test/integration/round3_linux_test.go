//go:build linux && integration

// Kernel tests for the third parity round and security audit run 2.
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
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
)

// dnsRunAs is dnsLearnRun with the caller's choice of how (or whether) the
// receiving process is watched, and of the helper verb.
func (e *env) dnsRunAs(t *testing.T, verb string, prep func(uint32), src net.PacketConn, resp []byte, ip, port string) int {
	t.Helper()
	portfile := filepath.Join(e.tmp, "dnsport3-"+strings.ReplaceAll(t.Name(), "/", "_"))
	os.Remove(portfile)
	return e.gated(t, func(pid uint32) {
		if prep != nil {
			prep(pid)
		}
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
	}, verb, portfile, ip, port)
}

func verdictOf(t *testing.T, path string) uint32 {
	t.Helper()
	return E.ld.DumpVerdicts()[E.fileID(t, path)]
}

// ---- A1 is in TestFdPassSendNeedsTheTreeApproval (observe stays hard) --------

// ---- A2. deny by name learns from any process's answers ----------------------

func TestDenyByNameLearnsFromAnAnswerAnUnwatchedProcessReceived(t *testing.T) {
	const addr = "127.0.0.101"
	port := listenAt(t, addr)
	ip := net.ParseIP(addr)
	rs := resolverSock(t)
	defer rs.Close()
	if err := E.ld.DenyName("*.anyproc.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyName("*.anyproc.hn.test"); _ = E.ld.ForgetNameDeny(ip) }()
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitOK {
		t.Fatalf("control: watched connect before any answer: exit %d, want 0", got)
	}
	// An UNWATCHED process resolves the denied name. It is not itself held.
	got := E.dnsRunAs(t, "dns-connect", nil, rs, dnsResponse("x.anyproc.hn.test", ip), addr, port)
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitOK {
		t.Fatalf("the unwatched resolver was itself blocked: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitBlocked {
		t.Errorf("watched connect to an address an unwatched process resolved for a denied name: exit %d, want %d", got, exitBlocked)
	}
	// The allow side did NOT widen: an unwatched process's answer for an
	// allowed name teaches nothing.
	const addr2 = "127.0.0.102"
	port2 := listenAt(t, addr2)
	ip2 := net.ParseIP(addr2)
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	if err := E.ld.AllowName("ok.anyproc2.hn.test"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DisallowName("ok.anyproc2.hn.test"); _ = E.ld.ForgetIP(ip2) }()
	_ = E.dnsRunAs(t, "dns-connect", nil, rs, dnsResponse("ok.anyproc2.hn.test", ip2), addr2, port2)
	if got := E.gated(t, E.watch, "connect", addr2, port2); got != exitBlocked {
		t.Errorf("an unwatched process's answer was learned into the allow set: exit %d, want %d", got, exitBlocked)
	}
}

// ---- A3. joining an existing tree --------------------------------------------

// A child that existed BEFORE its parent was watched is found by
// AdoptDescendants, joins the parent's tree (not a tree of its own), and is
// gated from then on.
func TestAdoptDescendantsBringsAnExistingChildIntoTheRootsTree(t *testing.T) {
	cmd := exec.Command(E.helper, "degraded", "connect", E.deniedIP, E.dport())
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
		t.Fatalf("parse %q: %v", line, err)
	}
	if !waitProcState(cpid, 'T', 5*time.Second) {
		kill()
		t.Fatalf("child did not stop")
	}
	if err := E.ld.Watch(top); err != nil {
		kill()
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unwatch(top); _ = E.ld.Unwatch(uint32(cpid)) }()
	if _, present, _ := E.ld.WatchedValue(uint32(cpid)); present {
		kill()
		t.Fatalf("the pre-existing child is already watched; the test proves nothing")
	}
	adopted, err := E.ld.AdoptDescendants(top)
	if err != nil {
		kill()
		t.Fatalf("AdoptDescendants: %v", err)
	}
	found := false
	for _, p := range adopted {
		if p == uint32(cpid) {
			found = true
		}
	}
	if !found {
		t.Errorf("AdoptDescendants = %v, want it to include the child %d", adopted, cpid)
	}
	tt, tr, _ := E.ld.TreeRootOf(top)
	ct, cr, ok := E.ld.TreeRootOf(uint32(cpid))
	if !ok || ct != tt || cr != tr || cr != top {
		t.Errorf("child tree = (%d, root %d, %v), want the root's (%d, root %d)", ct, cr, ok, tt, top)
	}
	// A second pass finds nothing more, and re-joining is a no-op.
	if again, _ := E.ld.AdoptDescendants(top); len(again) != 0 {
		t.Errorf("second AdoptDescendants = %v, want none", again)
	}
	if err := E.ld.WatchInto(uint32(cpid), tt); err != nil {
		t.Errorf("WatchInto the tree it is already in: %v", err)
	}
	if err := E.ld.WatchInto(uint32(cpid), tt+1_000_000); err == nil {
		t.Errorf("WatchInto accepted a tree id that was never issued")
	}
	_ = syscall.Kill(cpid, syscall.SIGCONT)
	err = cmd.Wait()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	}
	if code != exitBlocked {
		t.Errorf("adopted child's connect to a denied address: exit %d, want %d", code, exitBlocked)
	}
}

// ---- A4. a freed inode takes its verdict with it -----------------------------

func TestFreedInodeDropsItsWholeVerdict(t *testing.T) {
	gone := func(id enforcer.FileID) bool {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, ok := E.ld.DumpVerdicts()[id]; !ok {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}
	allowed := E.payload(t, "free-allowed-bin")
	aid := E.fileID(t, allowed)
	if err := E.ld.AllowExec(aid); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "exec", allowed); got != exitOK {
		t.Fatalf("control: allowed exec: exit %d, want 0", got)
	}
	// A second NAME keeps the file alive: unlinking one name frees nothing.
	alias := filepath.Join(E.tmp, "free-allowed-bin.alias")
	os.Remove(alias)
	if err := os.Link(allowed, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if v := E.ld.DumpVerdicts()[aid]; v&1 == 0 {
		t.Fatalf("removing ONE of two names dropped the exec-allow (verdict %#x); only a freed inode should", v)
	}
	if err := os.Remove(allowed); err != nil {
		t.Fatal(err)
	}
	if !gone(aid) {
		t.Errorf("the exec-allow of a deleted file is still in the map: a new file reusing inode %d would run unasked", aid.Ino)
	}
	// The rule is the whole entry: a deny does not outlive its file either.
	denied := E.payload(t, "free-denied-bin")
	did := E.fileID(t, denied)
	if err := E.ld.DenyBinary(denied); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(denied); err != nil {
		t.Fatal(err)
	}
	if !gone(did) {
		t.Errorf("the deny of a deleted file is still in the map: it would pin an unrelated file reusing inode %d", did.Ino)
	}
	// Where the filesystem reuses inode numbers, the new file must not run.
	var reused string
	for i := 0; i < 400 && reused == ""; i++ {
		p := filepath.Join(E.tmp, fmt.Sprintf("free-reuse-%d", i))
		data, _ := os.ReadFile("/bin/true")
		if err := os.WriteFile(p, data, 0o755); err != nil {
			t.Fatal(err)
		}
		if E.fileID(t, p) == aid {
			reused = p
		} else {
			os.Remove(p)
		}
	}
	if reused == "" {
		t.Logf("this filesystem did not reuse inode %d in 400 creates; the map entry being gone is the proof here", aid.Ino)
		return
	}
	if got := E.gated(t, E.watch, "exec", reused); got != exitBlocked {
		t.Errorf("a NEW file that reused the freed inode number ran: exit %d, want %d", got, exitBlocked)
	}
}

// ---- A5 / A6. what an event says ------------------------------------------------

// A refused OPEN of a denied binary is a file.open event and a refused EXEC of
// it is an exec event, both naming the path.
func TestDeniedInodeOpenAndExecAreReportedAsWhatTheyWere(t *testing.T) {
	p := E.payload(t, "denied-open-vs-exec")
	if err := E.ld.DenyBinary(p); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyBinary(p) }()
	var pid int
	note := func(q uint32) { pid = int(q) }
	if got := E.gated(t, note, "open", p); got != exitBlocked {
		t.Fatalf("open of a denied binary: exit %d, want %d", got, exitBlocked)
	}
	evs := eventsFor(pid, func(*enforcer.Event) bool { return true })
	if len(evs) != 1 || evs[0].Kind != enforcer.KindFileOpen || evs[0].Target != p {
		t.Errorf("open of a denied binary reported as %+v, want one file.open naming %s", evs, p)
	}
	if got := E.gated(t, note, "exec", p); got != exitBlocked {
		t.Fatalf("exec of a denied binary: exit %d, want %d", got, exitBlocked)
	}
	evs = eventsFor(pid, func(*enforcer.Event) bool { return true })
	if len(evs) != 1 || evs[0].Kind != enforcer.KindExec || evs[0].Target != p {
		t.Errorf("exec of a denied binary reported as %+v, want one exec naming %s", evs, p)
	}
}

// In observe posture a create that would be denied is ONE would-deny event.
func TestObserveCreateIsOneEvent(t *testing.T) {
	dir := mkdir(t, "observe-create")
	nu := filepath.Join(dir, "n.txt")
	os.Remove(nu)
	withObserve(t, func() {
		var pid int
		prep := func(p uint32) { pid = int(p); E.watch(p) }
		if got := E.gated(t, prep, "create", nu); got != exitOK {
			t.Fatalf("observe: create: exit %d, want 0", got)
		}
		evs := eventsFor(pid, func(*enforcer.Event) bool { return true })
		if len(evs) != 1 || !evs[0].WouldDeny || evs[0].Target != nu {
			t.Errorf("observe create: %d events %+v, want exactly one would-deny naming %s", len(evs), evs, nu)
		}
	})
}

// chown, symlink and rmdir denials each name the real path, once.
func TestChownSymlinkRmdirEventsCarryTheRealPath(t *testing.T) {
	dir := mkdir(t, "evpath3")
	f := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	sub := mkdir(t, "evpath3/sub")
	link := filepath.Join(dir, "sl")
	for _, c := range []struct {
		act  []string
		want string
		kind enforcer.EventKind
	}{
		{[]string{"chown", f}, f, enforcer.KindFileWrite},
		{[]string{"symlink", "/etc/passwd", link}, link, enforcer.KindFileWrite},
		{[]string{"rmdir", sub}, sub, enforcer.KindFileDelete},
	} {
		var pid int
		prep := func(p uint32) { pid = int(p); E.watch(p) }
		if got := E.gated(t, prep, c.act...); got != exitBlocked {
			t.Errorf("%v: exit %d, want %d", c.act, got, exitBlocked)
			continue
		}
		evs := eventsFor(pid, func(*enforcer.Event) bool { return true })
		if len(evs) != 1 || evs[0].Target != c.want || evs[0].Kind != c.kind {
			t.Errorf("%v: events %+v, want one %v naming %s", c.act, evs, c.kind, c.want)
		}
	}
}

// ---- audit: DNS deny cannot be escaped by a long name or a short buffer ------

func TestDeniedWildcardCatchesAnOverlongName(t *testing.T) {
	const addr = "127.0.0.103"
	port := listenAt(t, addr)
	ip := net.ParseIP(addr)
	rs := resolverSock(t)
	defer rs.Close()
	if err := E.ld.DenyName("*.long.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyName("*.long.hn.test"); _ = E.ld.ForgetNameDeny(ip) }()
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 40) + ".long.hn.test"
	if len(long) <= 120 {
		t.Fatalf("test name is only %d bytes", len(long))
	}
	got := E.dnsRunAs(t, "dns-connect", E.watch, rs, dnsResponse(long, ip), addr, port)
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitBlocked {
		t.Fatalf("a %d-byte name under a denied wildcard was not denied: exit %d, want %d", len(long), got, exitBlocked)
	}
	// An over-long name is never LEARNED, even under an allowed wildcard.
	const addr2 = "127.0.0.104"
	port2 := listenAt(t, addr2)
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	if err := E.ld.AllowName("*.longok.hn.test"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DisallowName("*.longok.hn.test"); _ = E.ld.ForgetIP(net.ParseIP(addr2)) }()
	long2 := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".longok.hn.test"
	if got := E.dnsRunAs(t, "dns-connect", E.watch, rs, dnsResponse(long2, net.ParseIP(addr2)), addr2, port2); got != exitBlocked {
		t.Errorf("an over-long name under an ALLOWED wildcard was learned: exit %d, want %d", got, exitBlocked)
	}
}

func TestDeniedNameAnswerReceivedTruncatedStillBlocks(t *testing.T) {
	const addr = "127.0.0.105"
	port := listenAt(t, addr)
	ip := net.ParseIP(addr)
	rs := resolverSock(t)
	defer rs.Close()
	if err := E.ld.DenyName("trunc.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyName("trunc.hn.test"); _ = E.ld.ForgetNameDeny(ip) }()
	// The receiver takes 8 bytes with MSG_TRUNC; the deny is written from the
	// datagram the kernel holds, all of it.
	got := E.dnsRunAs(t, "dns-connect-trunc", E.watch, rs, dnsResponse("trunc.hn.test", ip), addr, port)
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitBlocked {
		t.Fatalf("a denied name received with MSG_TRUNC was not denied: exit %d, want %d", got, exitBlocked)
	}
}

// ---- audit: scratch state is per task ------------------------------------------

func TestFileScratchKeyIsNotSwappedBySameCPUPreemption(t *testing.T) {
	dir := mkdir(t, "race-ok")
	okf := filepath.Join(dir, "ok.txt")
	bad := E.dataFile(t, "race-denied.txt", "x")
	if err := os.WriteFile(okf, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.AllowPathWrites(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(dir) }()
	switch got := E.gated(t, E.watch, "race-openw", okf, bad, "150000"); got {
	case exitBlocked:
	case exitOK:
		t.Fatalf("a DENIED write-open got through while another task on the same CPU opened an allowed path")
	default:
		t.Fatalf("an ALLOWED write-open was refused under contention (exit %d): judged on another task's path", got)
	}
}

func TestUnixScratchKeyIsNotSwappedBySameCPUPreemption(t *testing.T) {
	okS := filepath.Join(E.tmp, "race-ok.sock")
	badS := filepath.Join(E.tmp, "race-bad.sock")
	for _, p := range []string{okS, badS} {
		os.Remove(p)
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go acceptLoop(ln)
	}
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	if err := E.ld.AllowUnixPath(okS); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetUnixPath(okS) }()
	switch got := E.gated(t, E.watch, "race-unix", okS, badS, "60000"); got {
	case exitBlocked:
	case exitOK:
		t.Fatalf("a connect to a DENIED socket got through under same-CPU contention")
	default:
		t.Fatalf("a connect to the ALLOWED socket was refused under contention (exit %d)", got)
	}
}

// ---- audit: path grants, quiet arrivals -----------------------------------------

// A path grant names a name. Linking a write-sealed file to that name does not
// make the sealed file writable.
func TestPathGrantDoesNotOpenASealedInodeLinkedToTheGrantedName(t *testing.T) {
	dir := mkdir(t, "grant-seal")
	sealed := filepath.Join(dir, "sealed.conf")
	if err := os.WriteFile(sealed, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	id := E.fileID(t, sealed)
	if err := E.ld.WriteDenyInode(id); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnWriteDenyInode(id) }()
	name := filepath.Join(dir, "granted.txt")
	os.Remove(name)
	granted := func(p uint32) {
		E.watch(p)
		if err := E.ld.PreAuthorizePath(pathAuth(p, enforcer.KindFileWrite, name, time.Minute)); err != nil {
			t.Fatalf("PreAuthorizePath: %v", err)
		}
	}
	// Control: the grant does open the name for an ordinary new file.
	if got := E.gated(t, granted, "create", name); got != exitOK {
		t.Fatalf("control: granted create: exit %d, want 0", got)
	}
	os.Remove(name)
	if got := E.gated(t, granted, "hardlink-write", sealed, name); got != exitBlocked {
		t.Errorf("write to a SEALED file through the granted name: exit %d, want %d", got, exitBlocked)
	}
	// And by a link made beforehand, by someone else.
	os.Remove(name)
	if err := os.Link(sealed, name); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(name)
	for _, act := range []string{"openw", "truncate", "chmod"} {
		if got := E.gated(t, granted, act, name); got != exitBlocked {
			t.Errorf("%s of a sealed file through the granted name: exit %d, want %d", act, got, exitBlocked)
		}
	}
	if b, _ := os.ReadFile(sealed); string(b) != "keep" {
		t.Errorf("the sealed file changed: %q", b)
	}
}

// A file under default-deny, hardlinked by a watched process into a directory
// it may write, does not become writable through the new name.
func TestHardlinkIntoAnAllowedDirectoryDoesNotMakeTheFileWritable(t *testing.T) {
	okdir := mkdir(t, "alias-ok")
	target := E.dataFile(t, "alias-protected.txt", "keep")
	if err := E.ld.AllowPathWrites(okdir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(okdir) }()
	if got := E.gated(t, E.watch, "openw", target); got != exitBlocked {
		t.Fatalf("control: the protected file by its own name: exit %d, want %d", got, exitBlocked)
	}
	alias := filepath.Join(okdir, "alias.txt")
	if got := E.gated(t, E.watch, "hardlink-write", target, alias); got != exitBlocked {
		t.Errorf("write through a hardlink made in an allowed directory: exit %d, want %d", got, exitBlocked)
	}
	// The mark stays on the inode: a later process, a pre-made alias.
	os.Remove(alias)
	if err := os.Link(target, alias); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alias)
	if got := E.gated(t, E.watch, "openw", alias); got != exitBlocked {
		t.Errorf("write through the alias by a later process: exit %d, want %d", got, exitBlocked)
	}
	// An explicit approval of the inode still opens it.
	approved := func(p uint32) {
		E.watch(p)
		if err := E.ld.PreAuthorize(preAuth(p, enforcer.KindFileWrite, alias, time.Minute)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, approved, "openw", alias); got != exitOK {
		t.Errorf("approved write to the aliased inode: exit %d, want 0", got)
	}
	// A file in the allowed directory that was never linked is unaffected.
	plain := filepath.Join(okdir, "plain.txt")
	if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "openw", plain); got != exitOK {
		t.Errorf("ordinary file in the allowed directory: exit %d, want 0", got)
	}
}

// When the verdict map has no room to seal it, a file may not ARRIVE at a
// quiet path at all - by create, rename or link, for any process.
func TestQuietArrivalStaysSealedWhenTheVerdictMapIsFull(t *testing.T) {
	dir := mkdir(t, "quiet-full")
	p := filepath.Join(dir, "cred.json")
	os.Remove(p)
	if err := E.ld.QuietDenyPath(p); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(p) }()
	src := filepath.Join(dir, "src.tmp")
	if err := os.WriteFile(src, []byte("v"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Fill the map with throwaway entries.
	var filler []enforcer.FileID
	defer func() {
		for _, id := range filler {
			_ = E.ld.UnAllowExec(id)
		}
	}()
	for i := uint64(1); i < 80000; i++ {
		id := enforcer.FileID{Dev: 0xdead0000, Ino: i}
		if err := E.ld.AllowExec(id); err != nil {
			break
		}
		filler = append(filler, id)
	}
	if len(filler) >= 79999 {
		t.Fatalf("the verdict map never filled")
	}
	before := E.ld.QuietSealFailures()
	if err := os.WriteFile(p, []byte("x"), 0o600); err == nil {
		t.Errorf("a file was CREATED at a quiet path with no room to seal it")
		os.Remove(p)
	}
	if err := os.Rename(src, p); err == nil {
		t.Errorf("a file was RENAMED onto a quiet path with no room to seal it")
		_ = os.Rename(p, src)
	}
	if err := os.Link(src, p); err == nil {
		t.Errorf("a file was LINKED at a quiet path with no room to seal it")
		os.Remove(p)
	}
	if E.ld.QuietSealFailures() == before {
		t.Errorf("QuietSealFailures did not move")
	}
	// With room again, the arrival works and is sealed.
	for _, id := range filler[:64] {
		_ = E.ld.UnAllowExec(id)
	}
	filler = filler[64:]
	if err := os.Rename(src, p); err != nil {
		t.Fatalf("rename with room: %v", err)
	}
	if v := verdictOf(t, p); v&(1<<5) == 0 {
		t.Errorf("the arrived file is not sealed (verdict %#x)", v)
	}
}

// A rename onto a quiet path that is REFUSED leaves its source unsealed.
func TestQuietRefusedRenameDoesNotSealTheSource(t *testing.T) {
	dir := mkdir(t, "quiet-refused")
	p := filepath.Join(dir, "target.env")
	src := filepath.Join(dir, "source.txt")
	for _, f := range []string{p, src} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := E.ld.AllowPathWrites(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(dir) }()
	if err := E.ld.QuietDenyPath(p); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(p) }()
	if got := E.gated(t, E.watch, "rename", src, p); got != exitBlocked {
		t.Fatalf("watched rename onto a quiet path: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "link", src, p+".x"); got != exitOK {
		t.Logf("link control: exit %d", got)
	}
	if v := verdictOf(t, src); v&(1<<5) != 0 {
		t.Errorf("the source of a REFUSED rename was sealed (verdict %#x)", v)
	}
	if got := E.gated(t, E.watch, "open", src); got != exitOK {
		t.Errorf("the source of a refused rename is no longer readable: exit %d, want 0", got)
	}
}

// ---- audit: indirect kills -------------------------------------------------------

func TestWatchedProcessCannotKillAProtectedPidOutsideTaskKill(t *testing.T) {
	spin := func() *exec.Cmd {
		c := exec.Command("sh", "-c", "while :; do :; done")
		if err := c.Start(); err != nil {
			t.Skipf("cannot start a spinner: %v", err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _, _ = c.Process.Wait() })
		return c
	}
	died := func(c *exec.Cmd, wait time.Duration) bool {
		done := make(chan struct{})
		go func() { _, _ = c.Process.Wait(); close(done) }()
		select {
		case <-done:
			return true
		case <-time.After(wait):
			return false
		}
	}
	// Controls: each route really kills an UNPROTECTED process.
	c := spin()
	_ = E.gated(t, nil, "sigio-kill", fmtInt(c.Process.Pid))
	sigioWorks := died(c, 2*time.Second)
	c = spin()
	_ = E.gated(t, nil, "prlimit-cpu", fmtInt(c.Process.Pid))
	rlimitWorks := died(c, 5*time.Second)
	if !sigioWorks && !rlimitWorks {
		t.Skip("neither indirect kill works on this kernel; nothing to prove")
	}
	for _, mode := range []struct {
		name string
		prep func(uint32)
	}{{"watched", E.watch}, {"egress-only", E.watchEgress}} {
		if sigioWorks {
			p := spin()
			if err := E.ld.Protect(uint32(p.Process.Pid)); err != nil {
				t.Fatal(err)
			}
			_ = E.gated(t, mode.prep, "sigio-kill", fmtInt(p.Process.Pid))
			if died(p, 1500*time.Millisecond) {
				t.Errorf("%s: an fd-owner signal killed a protected pid", mode.name)
			}
			_ = E.ld.Unprotect(uint32(p.Process.Pid))
		}
		if rlimitWorks {
			p := spin()
			if err := E.ld.Protect(uint32(p.Process.Pid)); err != nil {
				t.Fatal(err)
			}
			if got := E.gated(t, mode.prep, "prlimit-cpu", fmtInt(p.Process.Pid)); got != exitBlocked {
				t.Errorf("%s: prlimit on a protected pid: exit %d, want %d", mode.name, got, exitBlocked)
			}
			if died(p, 3*time.Second) {
				t.Errorf("%s: a CPU limit killed a protected pid", mode.name)
			}
			_ = E.ld.Unprotect(uint32(p.Process.Pid))
		}
	}
}

// ---- audit: forged DNS answers -----------------------------------------------------

// A watched process cannot bind the DNS port, so it cannot be the source of an
// "answer"; with the box's resolvers programmed, an answer from any other
// address is ignored; and an exempt address is never denied by an answer.
func TestWatchedProcessCannotForgeADNSAnswerFromItsOwnPort53Socket(t *testing.T) {
	if got := E.gated(t, nil, "bind53", "127.0.0.2"); got != exitOK {
		t.Skipf("control: an unwatched bind of 127.0.0.2:53 did not work here (exit %d)", got)
	}
	for _, m := range []struct {
		name string
		prep func(uint32)
	}{{"watched", E.watch}, {"egress-only", E.watchEgress}} {
		var pid int
		prep := func(p uint32) { pid = int(p); m.prep(p) }
		if got := E.gated(t, prep, "bind53", "127.0.0.2"); got != exitBlocked {
			t.Errorf("%s process bound UDP port 53: exit %d, want %d", m.name, got, exitBlocked)
		}
		if evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Target == "(bind-dns)" }); len(evs) == 0 {
			t.Errorf("%s: no (bind-dns) event", m.name)
		}
	}
	// Source-address trust.
	const addr = "127.0.0.106"
	port := listenAt(t, addr)
	ip := net.ParseIP(addr)
	rs := resolverSock(t) // sends from 127.0.0.1:53
	defer rs.Close()
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	if err := E.ld.AllowName("src.hn.test"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DisallowName("src.hn.test"); _ = E.ld.ForgetIP(ip) }()
	defer func() { _ = E.ld.SetDNSResolvers(nil) }()
	if err := E.ld.SetDNSResolvers([]net.IP{net.ParseIP("127.0.0.9")}); err != nil {
		t.Fatal(err)
	}
	got := E.dnsRunAs(t, "dns-connect", E.watch, rs, dnsResponse("src.hn.test", ip), addr, port)
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitBlocked {
		t.Errorf("an answer from an address that is not a box resolver was learned: exit %d, want %d", got, exitBlocked)
	}
	if err := E.ld.SetDNSResolvers([]net.IP{net.ParseIP("127.0.0.1")}); err != nil {
		t.Fatal(err)
	}
	if got := E.dnsRunAs(t, "dns-connect", E.watch, rs, dnsResponse("src.hn.test", ip), addr, port); got != exitOK {
		t.Errorf("an answer from a programmed resolver was not learned: exit %d, want 0", got)
	}
	_ = E.ld.SetDNSResolvers(nil)
	_ = E.ld.DefaultEgress(true)

	// An exempt address cannot be denied by an answer.
	const safe = "127.0.0.107"
	sport := listenAt(t, safe)
	sip := net.ParseIP(safe)
	if err := E.ld.DenyName("*.exempt.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyName("*.exempt.hn.test"); _ = E.ld.ForgetNameDeny(sip) }()
	if err := E.ld.SetNameDenyExempt([]net.IP{sip}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.SetNameDenyExempt(nil) }()
	if got := E.dnsRunAs(t, "dns-connect", E.watch, rs, dnsResponse("a.exempt.hn.test", sip), safe, sport); got != exitOK {
		t.Errorf("a denied-name answer denied an EXEMPT address: exit %d, want 0", got)
	}
	if err := E.ld.SetNameDenyExempt(nil); err != nil {
		t.Fatal(err)
	}
	if got := E.dnsRunAs(t, "dns-connect", E.watch, rs, dnsResponse("a.exempt.hn.test", sip), safe, sport); got != exitBlocked {
		t.Errorf("control: without the exemption the address is denied: exit %d, want %d", got, exitBlocked)
	}
}

// ---- audit: loader --------------------------------------------------------------

// Moving to default-allow with a deny list: while the replace is still
// resolving hosts, the default has not opened yet.
func TestReprogramOpensTheNewDefaultOnlyAfterItsDenies(t *testing.T) {
	defer restoreBaseline(t)
	old := &compile.MapEntries{DefaultEgress: 2, DefaultFileWrite: 2}
	if _, _, err := E.ld.Reprogram(old, nil); err != nil {
		t.Fatal(err)
	}
	nu := &compile.MapEntries{DefaultEgress: 1, DefaultFileWrite: 2, EgressRules: []policy.EgressRule{
		{Action: policy.Deny, Host: "late-deny.hn.test", Port: E.deniedPort},
	}}
	mid := -1
	resolve := func(host string) ([]net.IP, error) {
		// Mid-replace: the host deny is not in the maps yet. If the default
		// were already open, this connect would pass.
		mid = E.gated(t, E.watch, "connect", E.deniedIP, E.dport())
		return []net.IP{net.ParseIP(E.deniedIP)}, nil
	}
	if _, _, err := E.ld.Reprogram(nu, resolve); err != nil {
		t.Fatal(err)
	}
	if mid != exitBlocked {
		t.Errorf("mid-replace connect to an address BOTH policies deny: exit %d, want %d", mid, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Errorf("after the replace, the denied host: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", E.allowedIP, E.aport()); got != exitOK {
		t.Errorf("after the replace, default-allow: exit %d, want 0", got)
	}
}

func TestPolicyReplaceClearsUnixAllows(t *testing.T) {
	defer restoreBaseline(t)
	sock := filepath.Join(E.tmp, "replace.sock")
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go acceptLoopHold(ln)
	me := &compile.MapEntries{DefaultEgress: 2, DefaultFileWrite: 2}
	if _, _, err := E.ld.Reprogram(me, nil); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.AllowUnixPath(sock); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetUnixPath(sock) }()
	if got := E.gated(t, E.watch, "unixstream", sock); got != exitOK {
		t.Fatalf("control: allowed unix socket: exit %d, want 0", got)
	}
	if _, _, err := E.ld.Reprogram(me, nil); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "unixstream", sock); got != exitBlocked {
		t.Errorf("a unix allow from the old policy survived Reprogram: exit %d, want %d", got, exitBlocked)
	}
	if err := E.ld.AllowUnixPath(sock); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.Reset(); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "unixstream", sock); got != exitBlocked {
		t.Errorf("a unix allow survived Reset: exit %d, want %d", got, exitBlocked)
	}
}

func TestAllowNeverLandsUnderAClearedHandle(t *testing.T) {
	ip := net.ParseIP("203.0.113.50")
	for round := 0; round < 40; round++ {
		h := newHandle()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for p := uint16(1); p < 200; p++ {
				if E.ld.AllowEgressFor(h, ip, p) != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			_ = E.ld.ClearEgressHandle(h)
		}()
		wg.Wait()
		if n := E.ld.EgressHandleEntries(h); n != 0 {
			t.Fatalf("round %d: %d allow entries exist under a cleared handle", round, n)
		}
	}
}

func TestRevokeWorksAfterTheApprovedFileWasRenamed(t *testing.T) {
	bin := E.payload(t, "revoke-renamed-bin")
	moved := bin + ".moved"
	os.Remove(moved)
	prep := func(pid uint32) {
		E.watch(pid)
		p := preAuth(pid, enforcer.KindExec, bin, time.Minute)
		if err := E.ld.PreAuthorize(p); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
		if err := os.Rename(bin, moved); err != nil {
			t.Fatal(err)
		}
		if err := E.ld.RevokePreAuth(p); err != nil {
			t.Fatalf("RevokePreAuth after the rename: %v", err)
		}
	}
	if got := E.gated(t, prep, "exec", moved); got != exitBlocked {
		t.Errorf("the approval outlived its revoke because the file had been renamed: exit %d, want %d", got, exitBlocked)
	}
	// The tree form.
	_ = os.Rename(moved, bin)
	treePrep := func(pid uint32) {
		E.watch(pid)
		p := preAuth(pid, enforcer.KindExec, bin, time.Minute)
		if err := E.ld.PreAuthorizeTree(p); err != nil {
			t.Fatalf("PreAuthorizeTree: %v", err)
		}
		if err := os.Rename(bin, moved); err != nil {
			t.Fatal(err)
		}
		tr, _, _ := E.ld.TreeRootOf(pid)
		if err := E.ld.RevokePreAuthTree(tr, p); err != nil {
			t.Fatalf("RevokePreAuthTree after the rename: %v", err)
		}
	}
	if got := E.gated(t, treePrep, "exec", moved); got != exitBlocked {
		t.Errorf("the tree approval outlived its revoke: exit %d, want %d", got, exitBlocked)
	}
}

// ---- audit: net -------------------------------------------------------------------

func TestEgressOnlyCannotCreateSocketsTheEgressGateNeverSees(t *testing.T) {
	for _, s := range [][]string{
		{"socket", "2", "5", "132"},  // AF_INET SOCK_SEQPACKET SCTP
		{"socket", "2", "1", "132"},  // AF_INET SOCK_STREAM SCTP
		{"socket", "2", "3", "1"},    // raw ICMP
		{"socket", "17", "3", "768"}, // AF_PACKET
	} {
		if got := E.gated(t, E.watchEgress, s...); got != exitBlocked {
			t.Errorf("egress-only %v: exit %d, want %d", s, got, exitBlocked)
		}
	}
	for _, s := range [][]string{{"socket", "2", "1", "0"}, {"socket", "2", "2", "17"}, {"socket", "1", "1", "0"}, {"netlink", "12"}} {
		if got := E.gated(t, E.watchEgress, s...); got != exitOK {
			t.Errorf("egress-only %v: exit %d, want 0", s, got)
		}
	}
}

func TestWatchedProcessCannotSetAnIPSourceRoute(t *testing.T) {
	if got := E.gated(t, nil, "srcroute"); got != exitOK {
		t.Skipf("control: an unwatched source route could not be set here (exit %d)", got)
	}
	if got := E.gated(t, E.watch, "srcroute"); got != exitBlocked {
		t.Errorf("watched IP_OPTIONS source route: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watchEgress, "srcroute"); got != exitBlocked {
		t.Errorf("egress-only IP_OPTIONS source route: exit %d, want %d", got, exitBlocked)
	}
}

// sendto with sa_family AF_UNSPEC is delivered to the address in the name; it
// is judged as that address.
func TestSendtoWithAnUnspecFamilyIsJudgedAsItsDestination(t *testing.T) {
	if got := E.gated(t, nil, "udp-unspec", E.deniedIP, E.dport()); got != exitOK {
		t.Skipf("control: the kernel did not accept an AF_UNSPEC name here (exit %d)", got)
	}
	if got := E.gated(t, E.watch, "udp-unspec", E.deniedIP, E.dport()); got != exitBlocked {
		t.Errorf("watched AF_UNSPEC sendto a denied address: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watchEgress, "udp-unspec", E.deniedIP, E.dport()); got != exitBlocked {
		t.Errorf("egress-only AF_UNSPEC sendto a denied address: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "udp-unspec", E.allowedIP, E.aport()); got != exitOK {
		t.Errorf("watched AF_UNSPEC sendto an allowed address: exit %d, want 0", got)
	}
}

// The unspecified address reaches this host; it is judged as loopback.
func TestConnectToTheUnspecifiedAddressIsJudgedAsLoopback(t *testing.T) {
	if got := E.gated(t, nil, "connect", "0.0.0.0", E.dport()); got != exitOK {
		t.Skipf("control: connect to 0.0.0.0 does not reach loopback here (exit %d)", got)
	}
	if got := E.gated(t, E.watch, "connect", "0.0.0.0", E.dport()); got != exitBlocked {
		t.Errorf("connect to 0.0.0.0:<port denied on 127.0.0.1>: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "udp", "0.0.0.0", E.dport()); got != exitBlocked {
		t.Errorf("sendto 0.0.0.0:<denied port>: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", "0.0.0.0", E.aport()); got != exitOK {
		t.Errorf("connect to 0.0.0.0:<allowed port>: exit %d, want 0", got)
	}
}

// With the host mount namespace required, a unix path allow does not apply in
// a private namespace, and a watched process may not chroot.
func TestUnixAllowAndChrootUnderTheHostNamespaceRequirement(t *testing.T) {
	sock := filepath.Join(E.tmp, "ns-unix.sock")
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go acceptLoopHold(ln)
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	if err := E.ld.AllowUnixPath(sock); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetUnixPath(sock) }()
	got := E.gated(t, E.watch, "unshared", "unixstream", sock)
	if got == exitInconclusive {
		t.Skip("cannot unshare a mount namespace here")
	}
	if got != exitOK {
		t.Fatalf("requirement off: allowed unix socket from a private namespace: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "chroot", E.tmp); got != exitOK {
		t.Fatalf("requirement off: watched chroot: exit %d, want 0", got)
	}
	if err := E.ld.SetRequireHostMountNS(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.SetRequireHostMountNS(false) }()
	if got := E.gated(t, E.watch, "unshared", "unixstream", sock); got != exitBlocked {
		t.Errorf("requirement on: unix path allow applied in a private namespace: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "unixstream", sock); got != exitOK {
		t.Errorf("requirement on: allowed unix socket in the host namespace: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "chroot", E.tmp); got != exitBlocked {
		t.Errorf("requirement on: watched chroot: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, nil, "chroot", E.tmp); got != exitOK {
		t.Errorf("requirement on: unwatched chroot: exit %d, want 0", got)
	}
}

// ---- audit: deferred checks -------------------------------------------------------

func TestReadOnlyOpenWithTruncIsGatedAsAWrite(t *testing.T) {
	f := E.dataFile(t, "rdonly-trunc.txt", "keep")
	if got := E.gated(t, E.watch, "open-rdonly-trunc", f); got != exitBlocked {
		t.Errorf("O_RDONLY|O_TRUNC on a write-denied file: exit %d, want %d", got, exitBlocked)
	}
	if b, _ := os.ReadFile(f); string(b) != "keep" {
		t.Errorf("the file was truncated: %q", b)
	}
}

// A denied binary held open and then unlinked is still denied when exec'd
// through /proc/<pid>/fd, for an unwatched process.
func TestDeniedBinaryStaysDeniedWhenUnlinkedWhileOpen(t *testing.T) {
	ctl := E.payload(t, "unlinked-control-bin")
	if got := E.gated(t, nil, "exec-unlinked", ctl); got != exitOK {
		t.Skipf("control: exec of an unlinked open file through /proc does not work here (exit %d)", got)
	}
	p := E.payload(t, "unlinked-denied-bin")
	if err := E.ld.DenyBinary(p); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenyBinary(p) }()
	// The open itself must be refused (the deny covers opens); to reach the
	// unlinked-exec case the file is opened BEFORE the deny by a holder.
	h, err := os.Open(p)
	if err == nil {
		h.Close()
		t.Fatalf("an unwatched open of a denied binary succeeded")
	}
	_ = E.ld.UndenyBinary(p)
	holder, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if err := E.ld.DenyBinary(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	// fd 3 in the helper is the held, now unlinked, denied binary.
	if got := E.gatedFiles(t, nil, []*os.File{holder}, "exec", "/proc/self/fd/3"); got != exitBlocked {
		t.Errorf("exec of a denied binary that was unlinked while open: exit %d, want %d", got, exitBlocked)
	}
}

// DenyBinary on a file that lives on an overlay mount: the identity userspace
// computes must be the one the kernel sees.
func TestDenyBinaryHoldsOnOverlayfs(t *testing.T) {
	base := mkdir(t, "ovl")
	for _, d := range []string{"lower", "upper", "work", "merged"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile("/bin/true")
	if err := os.WriteFile(filepath.Join(base, "lower", "tool"), data, 0o755); err != nil {
		t.Fatal(err)
	}
	merged := filepath.Join(base, "merged")
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", filepath.Join(base, "lower"), filepath.Join(base, "upper"), filepath.Join(base, "work"))
	if err := syscall.Mount("overlay", merged, "overlay", 0, opts); err != nil {
		t.Skipf("cannot mount an overlay here: %v", err)
	}
	defer syscall.Unmount(merged, syscall.MNT_DETACH)
	tool := filepath.Join(merged, "tool")
	if got := E.gated(t, nil, "exec", tool); got != exitOK {
		t.Fatalf("control: exec on the overlay: exit %d, want 0", got)
	}
	if err := E.ld.DenyBinary(tool); err != nil {
		t.Fatalf("DenyBinary on an overlay file: %v", err)
	}
	defer func() { _ = E.ld.UndenyBinary(tool) }()
	if got := E.gated(t, nil, "exec", tool); got != exitBlocked {
		t.Errorf("DenyBinary did not hold on overlayfs (userspace and kernel identity differ): exit %d, want %d", got, exitBlocked)
	}
}
