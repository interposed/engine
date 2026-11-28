//go:build linux && integration

// Kernel tests for the second parity round: tree-scoped target grants and the
// tree label on events, path grants, AF_UNIX grants and unnamed sockets, file
// creation, the host mount namespace requirement, port-scoped name allows,
// fd-pass send, and the fixes that came out of the security audit.
package integration

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/loader"
	"github.com/interposed/engine/policy"
)

// eventsOfTree returns the recorded events carrying tree id, waiting briefly
// for at least one.
func eventsOfTree(tree uint32) []*enforcer.Event {
	deadline := time.Now().Add(2 * time.Second)
	for {
		var out []*enforcer.Event
		recMu.Lock()
		for _, ev := range recBuf {
			if ev.Tree == tree {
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

// countEvents is how many events were recorded for pid, after the ring settles.
func countEvents(pid int) int {
	settle()
	recMu.Lock()
	defer recMu.Unlock()
	n := 0
	for _, ev := range recBuf {
		if ev.PID == pid {
			n++
		}
	}
	return n
}

func mkdir(t *testing.T, name string) string {
	t.Helper()
	d := filepath.Join(E.tmp, name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

func pathAuth(pid uint32, kind enforcer.EventKind, path string, ttl time.Duration) enforcer.PreAuth {
	return enforcer.PreAuth{PID: int(pid), Kind: kind, Target: path, ExpiresAt: time.Now().Add(ttl)}
}

// ---- 1. tree-scoped target grants, and the tree label on events -------------

// An approval for the tree covers a retry from a NEW child process; the
// per-process form does not; another tree is not covered; it expires exactly.
func TestTreeGrantCoversARetryFromANewChildProcess(t *testing.T) {
	bin := E.payload(t, "tree-grant-bin")
	f := E.dataFile(t, "tree-grant.txt", "x")
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()

	perProcess := func(kind enforcer.EventKind, target string) func(uint32) {
		return func(pid uint32) {
			E.watch(pid)
			if err := E.ld.PreAuthorize(preAuth(pid, kind, target, time.Minute)); err != nil {
				t.Fatalf("PreAuthorize: %v", err)
			}
		}
	}
	tree := func(kind enforcer.EventKind, target string, ttl, wait time.Duration) func(uint32) {
		return func(pid uint32) {
			E.watch(pid)
			if err := E.ld.PreAuthorizeTree(preAuth(pid, kind, target, ttl)); err != nil {
				t.Fatalf("PreAuthorizeTree: %v", err)
			}
			time.Sleep(wait)
		}
	}
	dst := net.JoinHostPort(E.allowedIP, E.aport())
	cases := []struct {
		name   string
		kind   enforcer.EventKind
		target string
		act    []string
	}{
		{"exec", enforcer.KindExec, bin, []string{"exec", bin}},
		{"file write", enforcer.KindFileWrite, f, []string{"openw", f}},
		{"connect", enforcer.KindConnect, dst, []string{"connect", E.allowedIP, E.aport()}},
	}
	for _, c := range cases {
		child := append([]string{"forked"}, c.act...)
		if got := E.gated(t, E.watch, child...); got != exitBlocked {
			t.Fatalf("%s control: no grant, child: exit %d, want %d", c.name, got, exitBlocked)
		}
		if got := E.gated(t, perProcess(c.kind, c.target), child...); got != exitBlocked {
			t.Errorf("%s: a PER-PROCESS grant to the parent let the child through: exit %d, want %d", c.name, got, exitBlocked)
		}
		if got := E.gated(t, tree(c.kind, c.target, time.Minute, 0), child...); got != exitOK {
			t.Errorf("%s: tree grant, retry from a new child: exit %d, want 0", c.name, got)
		}
		if got := E.gated(t, tree(c.kind, c.target, time.Minute, 0), c.act...); got != exitOK {
			t.Errorf("%s: tree grant, the root itself: exit %d, want 0", c.name, got)
		}
		if got := E.gated(t, tree(c.kind, c.target, 100*time.Millisecond, 300*time.Millisecond), child...); got != exitBlocked {
			t.Errorf("%s: after the tree grant expired: exit %d, want %d", c.name, got, exitBlocked)
		}
		// Another tree while this tree's grant is live.
		nested := func(pid uint32) {
			tree(c.kind, c.target, time.Minute, 0)(pid)
			if got := E.gated(t, E.watch, c.act...); got != exitBlocked {
				t.Errorf("%s: a different tree used the grant: exit %d, want %d", c.name, got, exitBlocked)
			}
		}
		if got := E.gated(t, nested, child...); got != exitOK {
			t.Errorf("%s: granted tree after the other tree ran: exit %d, want 0", c.name, got)
		}
	}
	// A tree grant never overrides a written deny.
	deniedDst := net.JoinHostPort(E.deniedIP, E.dport())
	if got := E.gated(t, tree(enforcer.KindConnect, deniedDst, time.Minute, 0), "connect", E.deniedIP, E.dport()); got != exitBlocked {
		t.Errorf("tree grant on a machine-denied address: exit %d, want %d", got, exitBlocked)
	}
	if err := E.ld.PreAuthorizeTree(preAuth(uint32(os.Getpid()), enforcer.KindExec, bin, time.Minute)); err == nil {
		t.Errorf("a tree grant for an unwatched pid was accepted")
	}
}

// Every event names its tree and the tree's root, a grant can be installed and
// revoked by tree id alone, and an id that was never issued is refused.
func TestEventsCarryTheTreeAndAGrantCanBeNamedByTreeID(t *testing.T) {
	f := E.dataFile(t, "tree-label.txt", "x")
	var root uint32
	var tree uint32
	prep := func(pid uint32) {
		E.watch(pid)
		root = pid
		tr, _, ok := E.ld.TreeRootOf(pid)
		if !ok {
			t.Fatalf("TreeRootOf(%d) not ok", pid)
		}
		tree = tr
	}
	if got := E.gated(t, prep, "forked", "openw", f); got != exitBlocked {
		t.Fatalf("control: child write: exit %d, want %d", got, exitBlocked)
	}
	evs := eventsOfTree(tree)
	if len(evs) == 0 {
		t.Fatalf("no event carries tree id %d", tree)
	}
	for _, ev := range evs {
		if ev.TreeRoot != int(root) {
			t.Errorf("event TreeRoot = %d, want the watched root %d", ev.TreeRoot, root)
		}
		if ev.PID == int(root) {
			t.Errorf("the event is from the root; the test wanted the CHILD's event labelled with the root")
		}
	}
	// The whole tree is gone now. The id still names it.
	p := enforcer.PreAuth{Kind: enforcer.KindFileWrite, Target: f, ExpiresAt: time.Now().Add(time.Minute)}
	if err := E.ld.PreAuthorizeTreeID(tree, p); err != nil {
		t.Errorf("PreAuthorizeTreeID for an exited tree: %v", err)
	}
	if err := E.ld.RevokePreAuthTree(tree, p); err != nil {
		t.Errorf("RevokePreAuthTree for an exited tree: %v", err)
	}
	if err := E.ld.PreAuthorizeTreeID(tree+1_000_000, p); err == nil {
		t.Errorf("a tree id that was never issued was accepted")
	}
	// Revoke by id takes effect for a live tree, for a target grant and a
	// tree-kind grant alike, with no live pid needed.
	revoked := func(kind enforcer.EventKind, target string) func(uint32) {
		return func(pid uint32) {
			E.watch(pid)
			q := preAuth(pid, kind, target, time.Minute)
			if err := E.ld.PreAuthorizeTree(q); err != nil {
				t.Fatalf("PreAuthorizeTree: %v", err)
			}
			tr, _, _ := E.ld.TreeRootOf(pid)
			q.PID = 0
			if err := E.ld.RevokePreAuthTree(tr, q); err != nil {
				t.Fatalf("RevokePreAuthTree: %v", err)
			}
		}
	}
	if got := E.gated(t, revoked(enforcer.KindFileWrite, f), "forked", "openw", f); got != exitBlocked {
		t.Errorf("revoked tree file grant: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, revoked(enforcer.KindSocketCreate, ""), "forked", "raw"); got != exitBlocked {
		t.Errorf("tree-kind approval revoked by tree id: exit %d, want %d", got, exitBlocked)
	}
}

// ---- 2 and 5. path grants, and creating files --------------------------------

// Creating a file in a denied area is refused once, with one event; a path
// grant for exactly that name opens it for the tree, before the file exists.
func TestPathGrantOpensCreatingAFileThatDoesNotExistYet(t *testing.T) {
	dir := mkdir(t, "pathgrant")
	nu := filepath.Join(dir, "new.txt")
	os.Remove(nu)
	var pid int
	plain := func(p uint32) { pid = int(p); E.watch(p) }
	if got := E.gated(t, plain, "create", nu); got != exitBlocked {
		t.Fatalf("create in a denied area: exit %d, want %d", got, exitBlocked)
	}
	if _, err := os.Stat(nu); err == nil {
		t.Errorf("the refused create still left a file behind")
	}
	if n := countEvents(pid); n != 1 {
		t.Errorf("a refused create emitted %d events, want exactly 1", n)
	}
	granted := func(kind enforcer.EventKind, path string, ttl, wait time.Duration) func(uint32) {
		return func(p uint32) {
			E.watch(p)
			if err := E.ld.PreAuthorizePath(pathAuth(p, kind, path, ttl)); err != nil {
				t.Fatalf("PreAuthorizePath: %v", err)
			}
			time.Sleep(wait)
		}
	}
	w := enforcer.KindFileWrite
	if got := E.gated(t, granted(w, nu, 100*time.Millisecond, 300*time.Millisecond), "create", nu); got != exitBlocked {
		t.Errorf("create after the path grant expired: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, granted(w, nu, time.Minute, 0), "create", filepath.Join(dir, "new.txt.other")); got != exitBlocked {
		t.Errorf("create of a sibling name: exit %d, want %d (the grant is exact)", got, exitBlocked)
	}
	if got := E.gated(t, granted(w, dir, time.Minute, 0), "create", nu); got != exitBlocked {
		t.Errorf("create under a granted DIRECTORY name: exit %d, want %d (nothing beneath is covered)", got, exitBlocked)
	}
	if got := E.gated(t, granted(w, nu, time.Minute, 0), "forked", "create", nu); got != exitOK {
		t.Errorf("granted create from a child: exit %d, want 0", got)
	}
	if _, err := os.Stat(nu); err != nil {
		t.Fatalf("the granted create made no file: %v", err)
	}
	// The same write grant covers the other write-class operations on the name.
	for _, act := range []string{"openw", "truncate", "chmod"} {
		if got := E.gated(t, E.watch, act, nu); got != exitBlocked {
			t.Errorf("control %s without a grant: exit %d, want %d", act, got, exitBlocked)
		}
		if got := E.gated(t, granted(w, nu, time.Minute, 0), act, nu); got != exitOK {
			t.Errorf("%s with a write grant: exit %d, want 0", act, got)
		}
	}
	// Deleting is its own kind.
	if got := E.gated(t, granted(w, nu, time.Minute, 0), "unlink", nu); got != exitBlocked {
		t.Errorf("unlink with only a WRITE grant: exit %d, want %d", got, exitBlocked)
	}
	// A rename needs both ends.
	moved := filepath.Join(dir, "moved.txt")
	os.Remove(moved)
	if got := E.gated(t, granted(w, nu, time.Minute, 0), "rename", nu, moved); got != exitBlocked {
		t.Errorf("rename with a grant for the source only: exit %d, want %d", got, exitBlocked)
	}
	both := func(p uint32) {
		granted(w, nu, time.Minute, 0)(p)
		if err := E.ld.PreAuthorizePath(pathAuth(p, w, moved, time.Minute)); err != nil {
			t.Fatalf("PreAuthorizePath: %v", err)
		}
	}
	if got := E.gated(t, both, "rename", nu, moved); got != exitOK {
		t.Errorf("rename with both ends granted: exit %d, want 0", got)
	}
	// (the rename helper moves the file back, so it is at nu again)
	if got := E.gated(t, granted(enforcer.KindFileDelete, nu, time.Minute, 0), "unlink", nu); got != exitOK {
		t.Errorf("unlink with a delete grant: exit %d, want 0", got)
	}
	if _, err := os.Stat(nu); err == nil {
		t.Fatalf("the granted unlink left the file in place")
	}
	// Revoked before use.
	revoked := func(p uint32) {
		E.watch(p)
		q := pathAuth(p, w, nu, time.Minute)
		if err := E.ld.PreAuthorizePath(q); err != nil {
			t.Fatalf("PreAuthorizePath: %v", err)
		}
		tr, _, _ := E.ld.TreeRootOf(p)
		if err := E.ld.RevokePreAuthPath(tr, q); err != nil {
			t.Fatalf("RevokePreAuthPath: %v", err)
		}
	}
	if got := E.gated(t, revoked, "create", nu); got != exitBlocked {
		t.Errorf("create with a revoked path grant: exit %d, want %d", got, exitBlocked)
	}
}

// An allowed write subtree covers creating, writing, truncating, chmod, mkdir,
// renaming within it and deleting; it does not cover a device node, nor a
// rename whose other end is outside it.
func TestAllowedSubtreeCoversCreateMkdirRenameChmodTruncateUnlink(t *testing.T) {
	dir := mkdir(t, "subtree-ok")
	out := mkdir(t, "subtree-out")
	if err := E.ld.AllowPathWrites(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(dir) }()
	a, b := filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.txt")
	os.Remove(a)
	os.Remove(b)
	steps := [][]string{
		{"create", a}, {"openw", a}, {"truncate", a}, {"chmod", a},
		{"mkdirp", filepath.Join(dir, "sub")}, {"mknodreg", filepath.Join(dir, "reg")},
		{"mknodp", filepath.Join(dir, "fifo")}, {"rename", a, b}, {"unlink", a},
	}
	for _, s := range steps {
		if got := E.gated(t, E.watch, s...); got != exitOK {
			t.Errorf("%v inside an allowed subtree: exit %d, want 0", s, got)
		}
	}
	if got := E.gated(t, E.watch, "socket", "1", "1", "0"); got != exitOK {
		t.Errorf("control: AF_UNIX socket creation: exit %d, want 0", got)
	}
	// Outside: each is refused.
	oa := filepath.Join(out, "a.txt")
	os.Remove(oa)
	for _, s := range [][]string{{"create", oa}, {"mkdirp", filepath.Join(out, "sub")}, {"mknodreg", filepath.Join(out, "reg")}} {
		if got := E.gated(t, E.watch, s...); got != exitBlocked {
			t.Errorf("%v outside the allowed subtree: exit %d, want %d", s, got, exitBlocked)
		}
	}
	// A rename out of the subtree needs the destination permitted too.
	if err := os.WriteFile(a, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "rename", a, oa); got != exitBlocked {
		t.Errorf("rename from the allowed subtree to outside it: exit %d, want %d", got, exitBlocked)
	}
}

// ---- 3 and 4. AF_UNIX: grants, and what is not egress -------------------------

// A connect grant by socket path opens that socket for its tree, for a time.
func TestUnixConnectGrantOpensTheSocketForItsTree(t *testing.T) {
	dgram := filepath.Join(E.tmp, "ug.dgram")
	stream := filepath.Join(E.tmp, "ug.stream")
	unixListeners(t, dgram, stream)
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	if got := E.gated(t, E.watch, "unixstream", stream); got != exitBlocked {
		t.Fatalf("control: unix connect with no grant: exit %d, want %d", got, exitBlocked)
	}
	granted := func(ttl, wait time.Duration) func(uint32) {
		return func(pid uint32) {
			E.watch(pid)
			if err := E.ld.PreAuthorizeTree(preAuth(pid, enforcer.KindConnect, stream, ttl)); err != nil {
				t.Fatalf("PreAuthorizeTree(unix): %v", err)
			}
			time.Sleep(wait)
		}
	}
	if got := E.gated(t, granted(time.Minute, 0), "forked", "unixstream", stream); got != exitOK {
		t.Errorf("granted unix connect + write from a child: exit %d, want 0", got)
	}
	if got := E.gated(t, granted(time.Minute, 0), "unixdgram", dgram); got != exitBlocked {
		t.Errorf("a grant for one socket opened another: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, granted(100*time.Millisecond, 300*time.Millisecond), "unixstream", stream); got != exitBlocked {
		t.Errorf("after the unix grant expired: exit %d, want %d", got, exitBlocked)
	}
	nested := func(pid uint32) {
		granted(time.Minute, 0)(pid)
		if got := E.gated(t, E.watch, "unixstream", stream); got != exitBlocked {
			t.Errorf("a different tree used the unix grant: exit %d, want %d", got, exitBlocked)
		}
	}
	if got := E.gated(t, nested, "unixstream", stream); got != exitOK {
		t.Errorf("granted tree: exit %d, want 0", got)
	}
}

// Under egress default-deny: a socketpair, an inherited socketpair end and a
// pipe are local plumbing and work; reaching a NAMED socket (pathname or
// abstract), by connect or through an inherited connection, stays gated.
func TestUnnamedUnixSocketsAndPipesAreNotEgress(t *testing.T) {
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	for _, act := range [][]string{{"socketpair-send"}, {"socketpair-send", "dgram"}, {"pipe-write"}, {"forked", "socketpair-send"}} {
		if got := E.gated(t, E.watch, act...); got != exitOK {
			t.Errorf("%v under egress default-deny: exit %d, want 0 (not egress)", act, got)
		}
	}
	// An inherited end of a socketpair made by an UNWATCHED parent.
	fds, err := socketpairFiles()
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer fds[0].Close()
	defer fds[1].Close()
	if got := E.gatedFiles(t, E.watch, []*os.File{fds[0]}, "fd-send", "3"); got != exitOK {
		t.Errorf("send on an inherited socketpair end: exit %d, want 0", got)
	}

	// An inherited connection to a NAMED socket is judged by that name.
	named := filepath.Join(E.tmp, "inherit.stream")
	os.Remove(named)
	ln, err := net.Listen("unix", named)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go acceptLoopHold(ln)
	c, err := net.Dial("unix", named)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	cf, err := c.(*net.UnixConn).File()
	if err != nil {
		t.Fatalf("conn file: %v", err)
	}
	defer cf.Close()
	if got := E.gatedFiles(t, E.watch, []*os.File{cf}, "fd-send", "3"); got != exitBlocked {
		t.Errorf("send on an inherited connection to a named socket: exit %d, want %d", got, exitBlocked)
	}
	if err := E.ld.AllowUnixPath(named); err != nil {
		t.Fatal(err)
	}
	if got := E.gatedFiles(t, E.watch, []*os.File{cf}, "fd-send", "3"); got != exitOK {
		t.Errorf("the same send once the name is allowed: exit %d, want 0", got)
	}
	_ = E.ld.ForgetUnixPath(named)

	// Abstract names: reachable under default-allow (so the listener works),
	// gated under default-deny, and not allow-listable.
	abs := "coretest-abs-" + filepath.Base(E.tmp)
	al, err := net.Listen("unix", "@"+abs)
	if err != nil {
		t.Fatalf("abstract listen: %v", err)
	}
	defer al.Close()
	go acceptLoop(al)
	if got := E.gated(t, E.watch, "unix-abstract", abs); got != exitBlocked {
		t.Errorf("connect to an abstract socket under default-deny: exit %d, want %d", got, exitBlocked)
	}
	_ = E.ld.DefaultEgress(true)
	if got := E.gated(t, E.watch, "unix-abstract", abs); got != exitOK {
		t.Errorf("control: abstract connect under default-allow: exit %d, want 0", got)
	}
}

func socketpairFiles() ([2]*os.File, error) {
	var out [2]*os.File
	fds, err := syscallSocketpair()
	if err != nil {
		return out, err
	}
	out[0] = os.NewFile(uintptr(fds[0]), "sp0")
	out[1] = os.NewFile(uintptr(fds[1]), "sp1")
	return out, nil
}

// acceptLoopHold accepts and keeps connections open (acceptLoop closes them,
// which would turn a later send into EPIPE rather than a verdict).
func acceptLoopHold(l net.Listener) {
	var held []net.Conn
	for {
		c, err := l.Accept()
		if err != nil {
			for _, h := range held {
				h.Close()
			}
			return
		}
		held = append(held, c)
	}
}

// ---- 8. fd-pass, send side ------------------------------------------------------

// A fully watched process may not send an fd over a unix socket without the
// tree's fd-pass approval; with it, it may. Others are not affected.
func TestFdPassSendNeedsTheTreeApproval(t *testing.T) {
	if err := E.ld.SetStrictFdPass(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.SetStrictFdPass(false) }()
	sock := filepath.Join(E.tmp, "scm-send.sock")
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go acceptLoopHold(ln)

	var pid int
	plain := func(p uint32) { pid = int(p); E.watch(p) }
	got := E.gated(t, plain, "scm-send", sock)
	if got == exitInconclusive {
		t.Skip("could not connect the unix socket")
	}
	if got != exitBlocked {
		t.Fatalf("watched fd send without an approval: exit %d, want %d", got, exitBlocked)
	}
	if evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindFDPass && ev.Target == "(scm-send)" }); len(evs) == 0 {
		t.Errorf("no fd.pass (scm-send) event for the refused send")
	}
	granted := func(p uint32) {
		E.watch(p)
		if err := E.ld.PreAuthorize(treeAuth(p, enforcer.KindFDPass, time.Minute)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, granted, "forked", "scm-send", sock); got != exitOK {
		t.Errorf("approved fd send from a child: exit %d, want 0", got)
	}
	if n := countEvents(func() int {
		var p int
		_ = E.gated(t, func(q uint32) { p = int(q); granted(q) }, "scm-send", sock)
		return p
	}()); n != 0 {
		t.Errorf("an approved fd send emitted %d events, want none", n)
	}
	// Receive side, strict: even a READ-ONLY fd needs the approval; with it
	// the fd arrives and nothing is emitted.
	ro, err := os.Open(E.dataFile(t, "scm-ro.txt", "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var rpid int
	rplain := func(p uint32) { rpid = int(p); E.watch(p) }
	if got := E.fdPassRunAs(t, "strict-recv-plain", sendFDOf(t, ro), rplain); got != exitBlocked {
		t.Errorf("strict: read-only fd received without an approval: exit %d, want %d", got, exitBlocked)
	}
	if evs := eventsFor(rpid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindFDPass && ev.Target == "(scm-recv)" }); len(evs) == 0 {
		t.Errorf("no fd.pass (scm-recv) event for the refused receive")
	}
	rgranted := func(p uint32) { rpid = int(p); granted(p) }
	if got := E.fdPassRunAs(t, "strict-recv-granted", sendFDOf(t, ro), rgranted); got != exitOK {
		t.Errorf("strict: read-only fd received with the approval: exit %d, want 0", got)
	}
	if n := countEvents(rpid); n != 0 {
		t.Errorf("an approved fd receive emitted %d events, want none", n)
	}
	// With the switch OFF the send is not gated at all (the engine default).
	_ = E.ld.SetStrictFdPass(false)
	if got := E.gated(t, E.watch, "scm-send", sock); got != exitOK {
		t.Errorf("strict off: watched fd send: exit %d, want 0", got)
	}
	_ = E.ld.SetStrictFdPass(true)
	// A plain send with no ancillary data is not an fd-pass.
	if got := E.gated(t, E.watch, "unixstream", sock); got != exitOK {
		t.Errorf("plain unix send: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watchEgress, "scm-send", sock); got != exitOK {
		t.Errorf("egress-only fd send: exit %d, want 0", got)
	}
	if got := E.gated(t, nil, "scm-send", sock); got != exitOK {
		t.Errorf("unwatched fd send: exit %d, want 0", got)
	}
	// Under the strict switch an fd-pass refusal is an integrity denial: hard
	// in observe posture too, both directions.
	withObserve(t, func() {
		if got := E.gated(t, E.watch, "scm-send", sock); got != exitBlocked {
			t.Errorf("observe: strict fd send: exit %d, want %d (hard)", got, exitBlocked)
		}
		if got := E.fdPassRunAs(t, "strict-recv-observe", sendFDOf(t, ro), E.watch); got != exitBlocked {
			t.Errorf("observe: strict fd receive: exit %d, want %d (hard)", got, exitBlocked)
		}
	})
}

// ---- 6. host mount namespace requirement ---------------------------------------

// With the requirement on, a watched process in a private mount namespace gets
// no path allow and no exec: both are refused, hard, with an event. Reads, the
// host namespace, and processes that are not fully watched are unaffected. A
// watched process may not mount. An unknown host namespace fails closed.
func TestHostMountNSRequirementDeniesWritesAndExecInAForeignNamespace(t *testing.T) {
	dir := mkdir(t, "mntns")
	f := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := E.payload(t, "mntns-bin")
	id := E.fileID(t, bin)
	if err := E.ld.AllowPathWrites(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(dir) }()
	if err := E.ld.AllowExec(id); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnAllowExec(id) }()

	// Off (the default): a private namespace changes nothing.
	got := E.gated(t, E.watch, "unshared", "openw", f)
	if got == exitInconclusive {
		t.Skip("cannot unshare a mount namespace here")
	}
	if got != exitOK {
		t.Fatalf("requirement off: write in a private namespace: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "mount-bind", dir, dir); got != exitOK {
		t.Fatalf("requirement off: watched bind mount: exit %d, want 0", got)
	}

	if err := E.ld.SetRequireHostMountNS(true); err != nil {
		t.Fatalf("SetRequireHostMountNS: %v", err)
	}
	defer func() { _ = E.ld.SetRequireHostMountNS(false) }()
	if on, inum := E.ld.RequireHostMountNS(); !on || inum == 0 {
		t.Fatalf("RequireHostMountNS = (%v, %d), want on with a known inum", on, inum)
	}
	// The host namespace is unaffected.
	if got := E.gated(t, E.watch, "openw", f); got != exitOK {
		t.Errorf("requirement on, HOST namespace write: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "exec", bin); got != exitOK {
		t.Errorf("requirement on, HOST namespace exec: exit %d, want 0", got)
	}
	var pid int
	prep := func(p uint32) { pid = int(p); E.watch(p) }
	if got := E.gated(t, prep, "unshared", "openw", f); got != exitBlocked {
		t.Errorf("write in a private namespace, path allowed: exit %d, want %d", got, exitBlocked)
	}
	evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Target == "(foreign-mntns)" && !ev.WouldDeny })
	if len(evs) == 0 {
		for _, ev := range eventsFor(pid, func(*enforcer.Event) bool { return true }) {
			t.Logf("event: kind=%v target=%q wouldDeny=%v", ev.Kind, ev.Target, ev.WouldDeny)
		}
		t.Errorf("no (foreign-mntns) event for the refused write")
	}
	for _, act := range [][]string{{"create", filepath.Join(dir, "new")}, {"unlink", f}, {"mkdirp", filepath.Join(dir, "d")}, {"exec", bin}} {
		full := append([]string{"unshared"}, act...)
		if got := E.gated(t, E.watch, full...); got != exitBlocked {
			t.Errorf("%v in a private namespace: exit %d, want %d", act, got, exitBlocked)
		}
	}
	// An approval does not open it either.
	approved := func(p uint32) {
		E.watch(p)
		_ = E.ld.PreAuthorizeTree(preAuth(p, enforcer.KindFileWrite, f, time.Minute))
		_ = E.ld.PreAuthorizePath(pathAuth(p, enforcer.KindFileWrite, f, time.Minute))
	}
	if got := E.gated(t, approved, "unshared", "openw", f); got != exitBlocked {
		t.Errorf("approved write in a private namespace: exit %d, want %d", got, exitBlocked)
	}
	withObserve(t, func() {
		if got := E.gated(t, E.watch, "unshared", "openw", f); got != exitBlocked {
			t.Errorf("observe: write in a private namespace: exit %d, want %d (hard)", got, exitBlocked)
		}
	})
	if got := E.gated(t, E.watch, "unshared", "open", f); got != exitOK {
		t.Errorf("READ in a private namespace: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "mount-bind", dir, dir); got != exitBlocked {
		t.Errorf("requirement on: watched bind mount: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, nil, "unshared", "openw", f); got != exitOK {
		t.Errorf("UNWATCHED write in a private namespace: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watchEgress, "unshared", "openw", f); got != exitOK {
		t.Errorf("egress-only write in a private namespace: exit %d, want 0", got)
	}
	// Unknown host namespace while on: every watched process is foreign.
	if err := E.ld.SetHostMountNS(0); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "openw", f); got != exitBlocked {
		t.Errorf("host namespace unknown: watched write: exit %d, want %d (fail closed)", got, exitBlocked)
	}
	if err := E.ld.SetRequireHostMountNS(false); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "unshared", "openw", f); got != exitOK {
		t.Errorf("requirement off again: exit %d, want 0", got)
	}
}

// ---- 7. port-scoped name allow ------------------------------------------------

// A name allowed with a port set opens its addresses on those ports only; the
// plain form still opens every port.
func TestAllowNamePortsOpensOnlyThosePorts(t *testing.T) {
	const addr = "127.0.0.83"
	p1, p2 := listenAt(t, addr), listenAt(t, addr)
	ip := net.ParseIP(addr)
	rs := resolverSock(t)
	defer rs.Close()
	if err := E.ld.DefaultEgress(false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DefaultEgress(true) }()
	forget := func() {
		_ = E.ld.ForgetIP(ip)
		_ = E.ld.ForgetIPPort(ip, portNum(t, p1))
		_ = E.ld.ForgetIPPort(ip, portNum(t, p2))
	}
	defer forget()
	defer func() { _ = E.ld.DisallowName("ports.hn.test") }()

	if err := E.ld.AllowNamePorts("ports.hn.test", portNum(t, p1), 9); err != nil {
		t.Fatalf("AllowNamePorts: %v", err)
	}
	got := E.dnsLearnRun(t, rs, dnsResponse("ports.hn.test", ip), addr, p1)
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitOK {
		t.Fatalf("learned address on a listed port: exit %d, want 0", got)
	}
	if got := E.gated(t, E.watch, "connect", addr, p2); got != exitBlocked {
		t.Errorf("learned address on an UNLISTED port: exit %d, want %d", got, exitBlocked)
	}
	if got := E.gated(t, E.watch, "connect", addr, p1); got != exitOK {
		t.Errorf("learned address on the listed port, later process: exit %d, want 0", got)
	}
	if err := E.ld.ForgetIPPort(ip, portNum(t, p1)); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "connect", addr, p1); got != exitBlocked {
		t.Errorf("after ForgetIPPort: exit %d, want %d", got, exitBlocked)
	}
	// The plain form: any port.
	forget()
	if err := E.ld.AllowName("ports.hn.test"); err != nil {
		t.Fatal(err)
	}
	if got := E.dnsLearnRun(t, rs, dnsResponse("ports.hn.test", ip), addr, p2); got != exitOK {
		t.Errorf("AllowName, any port: exit %d, want 0", got)
	}
	if err := E.ld.AllowNamePorts("x.hn.test", 1, 2, 3, 4, 5); err == nil {
		t.Errorf("five ports accepted; the cap is four")
	}
}

// ---- audit: silent deny against mutations, and files arriving later -----------

// A quiet-denied file cannot be truncated, removed, renamed, replaced or
// re-moded by a watched process, even inside an allowed subtree and even in
// observe posture, and none of it emits.
func TestQuietDenyHoldsAgainstMutationsInAnAllowedSubtree(t *testing.T) {
	dir := mkdir(t, "quiet-mut")
	secret := filepath.Join(dir, "secret.env")
	other := filepath.Join(dir, "other.txt")
	for _, p := range []string{secret, other} {
		if err := os.WriteFile(p, []byte("TOKEN=x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := E.ld.AllowPathWrites(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.ForgetPath(dir) }()
	if got := E.gated(t, E.watch, "truncate", other); got != exitOK {
		t.Fatalf("control: truncate in the allowed subtree: exit %d, want 0", got)
	}
	if err := os.WriteFile(other, []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := E.ld.QuietDenyPath(secret); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(secret) }()
	acts := [][]string{
		{"truncate", secret}, {"chmod", secret}, {"unlink", secret},
		{"rename", secret, filepath.Join(dir, "moved.env")},
		{"rename", other, secret}, // replace it
		{"link", secret, filepath.Join(dir, "alias.env")},
	}
	run := func(tag string) {
		for _, a := range acts {
			var pid int
			prep := func(p uint32) { pid = int(p); E.watch(p) }
			if got := E.gated(t, prep, a...); got != exitBlocked {
				t.Errorf("%s: %v on a quiet-denied file: exit %d, want %d", tag, a, got, exitBlocked)
			}
			noEvents(t, pid, tag+" "+a[0])
		}
	}
	run("enforce")
	withObserve(t, func() { run("observe") })
	if b, err := os.ReadFile(secret); err != nil || string(b) != "TOKEN=x" {
		t.Errorf("the quiet-denied file changed: %q, %v", b, err)
	}
}

// A file that arrives at a quiet path AFTER the rule - created there, or
// renamed there by the write-temp-then-rename every editor does - is sealed
// by inode on arrival, so a hardlink alias or a later rename does not shed it.
func TestQuietDenySealsAFileThatArrivesAfterTheRule(t *testing.T) {
	dir := mkdir(t, "quiet-arrive")
	p := filepath.Join(dir, "cred.json")
	os.Remove(p)
	if err := E.ld.QuietDenyPath(p); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UnquietDenyPath(p) }()
	check := func(tag string) {
		alias := filepath.Join(dir, "alias-"+tag)
		os.Remove(alias)
		if err := os.Link(p, alias); err != nil {
			t.Fatalf("%s: link: %v", tag, err)
		}
		if got := E.gated(t, E.watch, "open", alias); got != exitBlocked {
			t.Errorf("%s: watched read through an alias of a file that arrived after the rule: exit %d, want %d", tag, got, exitBlocked)
		}
		moved := filepath.Join(dir, "moved-"+tag)
		if err := os.Rename(p, moved); err != nil {
			t.Fatalf("%s: rename away: %v", tag, err)
		}
		if got := E.gated(t, E.watch, "open", moved); got != exitBlocked {
			t.Errorf("%s: watched read after the file was renamed away: exit %d, want %d", tag, got, exitBlocked)
		}
	}
	// Created in place by an unwatched process.
	if err := os.WriteFile(p, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("created")
	// Replaced by write-temp-then-rename.
	tmp := filepath.Join(dir, ".cred.tmp")
	if err := os.WriteFile(tmp, []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	check("renamed-in")
	// Hardlinked into place.
	src := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(src, []byte("v3"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(src, p); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "open", src); got != exitBlocked {
		t.Errorf("watched read of a file by its OTHER name after it was linked to a quiet path: exit %d, want %d", got, exitBlocked)
	}
	// Removing the rule lifts the seal on the file the path names now.
	if err := E.ld.UnquietDenyPath(p); err != nil {
		t.Fatal(err)
	}
	if got := E.gated(t, E.watch, "open", src); got != exitOK {
		t.Errorf("after UnquietDenyPath: exit %d, want 0", got)
	}
}

// ---- audit: deny by name, every answer ------------------------------------------

// A denied name's answer with more records than the old 16-record walk: the
// LAST address is denied too.
func TestDeniedNameWithManyAnswersBlocksTheLastOne(t *testing.T) {
	const last = "127.0.0.91"
	port := listenAt(t, last)
	rs := resolverSock(t)
	defer rs.Close()
	var ips []net.IP
	for i := 0; i < 23; i++ {
		ips = append(ips, net.IPv4(198, 51, 100, byte(100+i)).To4())
	}
	ips = append(ips, net.ParseIP(last))
	if err := E.ld.DenyName("many.hn.test", nil); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = E.ld.UndenyName("many.hn.test")
		for _, ip := range ips {
			_ = E.ld.ForgetNameDeny(ip)
		}
	}()
	got := E.dnsLearnRun(t, rs, dnsResponse("many.hn.test", ips...), last, port)
	if got == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if got != exitBlocked {
		t.Fatalf("connect to the 24th answer of a denied name: exit %d, want %d", got, exitBlocked)
	}
}

// ---- audit: policy replace --------------------------------------------------------

// An address the kernel learns for an OLD allowed name while Reprogram is
// running does not survive into the new policy.
func TestReprogramTrimsAnAddressLearnedWhileItRan(t *testing.T) {
	defer restoreBaseline(t)
	const addr = "127.0.0.92"
	port := listenAt(t, addr)
	ip := net.ParseIP(addr)
	rs := resolverSock(t)
	defer rs.Close()
	gen := func(trigger bool) *compile.MapEntries {
		me := &compile.MapEntries{DefaultEgress: 2, DefaultFileWrite: 2}
		if trigger {
			me.EgressRules = []policy.EgressRule{{Action: policy.Allow, Host: "trigger.hn.test", Port: 9}}
		}
		return me
	}
	if _, _, err := E.ld.Reprogram(gen(false), nil); err != nil {
		t.Fatalf("Reprogram gen1: %v", err)
	}
	if err := E.ld.AllowName("old.learn.hn.test"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.DisallowName("old.learn.hn.test"); _ = E.ld.ForgetIP(ip) }()
	inWindow := exitInconclusive
	resolve := func(host string) ([]net.IP, error) {
		// Mid-replace: the old name is still in the kernel's allow set, so
		// this lookup is learned by the kernel after the replace began.
		inWindow = E.dnsLearnRun(t, rs, dnsResponse("old.learn.hn.test", ip), addr, port)
		return []net.IP{net.ParseIP("198.51.100.7")}, nil
	}
	if _, _, err := E.ld.Reprogram(gen(true), resolve); err != nil {
		t.Fatalf("Reprogram gen2: %v", err)
	}
	if inWindow == exitInconclusive {
		t.Skip("helper never received the datagram")
	}
	if inWindow != exitOK {
		t.Fatalf("control: the lookup inside the replace window was not learned (exit %d); the test proves nothing", inWindow)
	}
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitBlocked {
		t.Errorf("address learned for an old name during the replace is still reachable: exit %d, want %d", got, exitBlocked)
	}
}

// When the old policy DENIED a resolved host:port and the new one QUARANTINES
// it, the quarantine lands: the address stays held, and an approval opens it
// (which a leftover deny would not allow, and a dropped rule would not need).
func TestReprogramKeepsAQuarantineWhereTheOldPolicyDenied(t *testing.T) {
	defer restoreBaseline(t)
	const addr = "127.0.0.93"
	port := listenAt(t, addr)
	resolve := staticHosts(map[string]string{"held.hn.test": addr})
	gen := func(a policy.Action) *compile.MapEntries {
		return &compile.MapEntries{DefaultEgress: 1, DefaultFileWrite: 2,
			EgressRules: []policy.EgressRule{{Action: a, Host: "held.hn.test", Port: mustPort(port)}}}
	}
	if _, _, err := E.ld.Reprogram(gen(policy.Deny), resolve); err != nil {
		t.Fatalf("Reprogram deny: %v", err)
	}
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitBlocked {
		t.Fatalf("gen1 deny: exit %d, want %d", got, exitBlocked)
	}
	if _, _, err := E.ld.Reprogram(gen(policy.Quarantine), resolve); err != nil {
		t.Fatalf("Reprogram quarantine: %v", err)
	}
	if got := E.gated(t, E.watch, "connect", addr, port); got != exitBlocked {
		t.Errorf("gen2 quarantine: exit %d, want %d (the rule was dropped)", got, exitBlocked)
	}
	approved := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.PreAuthorize(preAuth(pid, enforcer.KindConnect, net.JoinHostPort(addr, port), time.Minute)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, approved, "connect", addr, port); got != exitOK {
		t.Errorf("gen2 quarantine with an approval: exit %d, want 0 (it is still the old deny)", got)
	}
}

// ---- audit: the protected list ---------------------------------------------------

// Being on the protected list never exempts a WATCHED process from the bpf()
// ban, and protection ends when the protected process dies.
func TestProtectedListNeverExemptsAWatchedProcessAndEndsAtExit(t *testing.T) {
	both := func(pid uint32) {
		E.watch(pid)
		if err := E.ld.Protect(pid); err != nil {
			t.Fatalf("Protect: %v", err)
		}
	}
	if got := E.gated(t, both, "bpf"); got != exitBlocked {
		t.Errorf("a watched process that is also on the protected list called bpf(): exit %d, want %d", got, exitBlocked)
	}
	c, _ := sleeper(t)
	pid := uint32(c.Process.Pid)
	if err := E.ld.Protect(pid); err != nil {
		t.Fatal(err)
	}
	if !E.ld.Protected(pid) {
		t.Fatalf("Protected(%d) false right after Protect", pid)
	}
	_ = c.Process.Kill()
	_, _ = c.Process.Wait()
	deadline := time.Now().Add(2 * time.Second)
	for E.ld.Protected(pid) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if E.ld.Protected(pid) {
		t.Errorf("pid %d is still protected after its process died (a recycled pid would inherit it)", pid)
	}
}

// ---- event detail ---------------------------------------------------------------

// A denied operation's event names the real path (never a placeholder), a
// refused create is one event, and signal / ptrace / socket events carry the
// number and the target they were about.
func TestDeniedEventsCarryTheRealPathAndTheirNumbers(t *testing.T) {
	dir := mkdir(t, "evpath")
	existing := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(existing, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other.txt")
	cases := []struct {
		act  []string
		want string // the path the event must name
	}{
		{[]string{"create", filepath.Join(dir, "new.txt")}, filepath.Join(dir, "new.txt")},
		{[]string{"mkdirp", filepath.Join(dir, "newdir")}, filepath.Join(dir, "newdir")},
		{[]string{"mknodreg", filepath.Join(dir, "newnod")}, filepath.Join(dir, "newnod")},
		{[]string{"link", existing, filepath.Join(dir, "newlink")}, filepath.Join(dir, "newlink")},
		{[]string{"rename", existing, other}, existing},
		{[]string{"unlink", existing}, existing},
		{[]string{"chmod", existing}, existing},
		{[]string{"truncate", existing}, existing},
		{[]string{"openw", existing}, existing},
	}
	for _, c := range cases {
		var pid int
		prep := func(p uint32) { pid = int(p); E.watch(p) }
		if got := E.gated(t, prep, c.act...); got != exitBlocked {
			t.Errorf("%v: exit %d, want %d", c.act, got, exitBlocked)
			continue
		}
		evs := eventsFor(pid, func(*enforcer.Event) bool { return true })
		if len(evs) != 1 {
			t.Errorf("%v: %d events, want exactly 1", c.act, len(evs))
		}
		for _, ev := range evs {
			if ev.Target != c.want {
				t.Errorf("%v: event target %q, want the real path %q", c.act, ev.Target, c.want)
			}
		}
	}
	// A rename whose source is permitted reports the DESTINATION.
	if err := E.ld.AllowPathWriteExact(existing); err != nil {
		t.Fatal(err)
	}
	var pid int
	prep := func(p uint32) { pid = int(p); E.watch(p) }
	if got := E.gated(t, prep, "rename", existing, other); got != exitBlocked {
		t.Errorf("rename to a denied destination: exit %d, want %d", got, exitBlocked)
	}
	_ = E.ld.ForgetPathExact(existing)
	if evs := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Target == other }); len(evs) != 1 {
		t.Errorf("rename destination denial: want one event naming %q", other)
	}

	// Numbers.
	c, spid := sleeper(t)
	if err := E.ld.Protect(uint32(c.Process.Pid)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.Unprotect(uint32(c.Process.Pid)) }()
	if got := E.gated(t, prep, "kill", spid); got != exitBlocked {
		t.Fatalf("kill: exit %d", got)
	}
	sig := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindSignal })
	if len(sig) == 0 || sig[0].Num != 15 || sig[0].TargetPID != c.Process.Pid || sig[0].Target != "(signal-daemon)" {
		t.Errorf("signal event = %+v, want SIGTERM(15) at pid %d labelled (signal-daemon)", sig, c.Process.Pid)
	}
	_, tpid := sleeper(t)
	if got := E.gated(t, prep, "ptrace", tpid); got != exitBlocked {
		t.Fatalf("ptrace: exit %d", got)
	}
	pt := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindPtrace })
	if len(pt) == 0 || fmtInt(pt[0].TargetPID) != tpid {
		t.Errorf("ptrace event = %+v, want target pid %s", pt, tpid)
	}
	if got := E.gated(t, prep, "socket", "17", "3", "768"); got != exitBlocked {
		t.Fatalf("AF_PACKET socket: exit %d", got)
	}
	sk := eventsFor(pid, func(ev *enforcer.Event) bool { return ev.Kind == enforcer.KindSocketCreate })
	if len(sk) == 0 || sk[0].Num != 17 {
		t.Errorf("socket.create event = %+v, want family 17 (AF_PACKET)", sk)
	}
}

// Watching a process that is already in a watch tree keeps it in THAT tree:
// one session is one tree, so an approval for any pid in it covers all of it.
func TestWatchingAProcessAgainKeepsItInItsTree(t *testing.T) {
	prep := func(pid uint32) {
		E.watch(pid)
		t1, r1, ok := E.ld.TreeRootOf(pid)
		if !ok {
			t.Fatalf("TreeRootOf not ok")
		}
		E.watch(pid)
		_ = E.ld.WatchEgress(pid)
		E.watch(pid)
		t2, r2, _ := E.ld.TreeRootOf(pid)
		if t1 != t2 || r1 != r2 || r1 != pid {
			t.Errorf("re-watching changed the tree: (%d, root %d) -> (%d, root %d)", t1, r1, t2, r2)
		}
		if tr, ok := E.ld.TreeOf(pid); !ok || tr != t1 {
			t.Errorf("TreeOf = (%d, %v), want (%d, true)", tr, ok, t1)
		}
		if err := E.ld.PreAuthorize(treeAuth(pid, enforcer.KindSocketCreate, time.Minute)); err != nil {
			t.Fatalf("PreAuthorize: %v", err)
		}
	}
	if got := E.gated(t, prep, "forked", "socket", "17", "3", "768"); got != exitOK {
		t.Errorf("AF_PACKET from a child of a re-watched root with a socket-create approval: exit %d, want 0", got)
	}
}

// ---- 9 and 10. machine-wide SNI deny ---------------------------------------------

// captureListener accepts on loopback and reports how many bytes each
// connection delivered within a short window.
func captureListener(t *testing.T) (port string, got chan int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got = make(chan int, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
				buf := make([]byte, 4096)
				n, _ := c.Read(buf)
				got <- n
			}()
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, got
}

// With the machine-wide SNI deny on, a ClientHello naming a denied server is
// dropped for an UNWATCHED process; another name passes; observe passes and
// records; turning it off restores the unwatched process.
func TestMachineSNIDropsADeniedClientHelloFromAnyProcess(t *testing.T) {
	caps := loader.ProbeCapabilities()
	if !caps.MachineSNI() {
		t.Skipf("machine-wide SNI is not available here: %+v", caps)
	}
	port, got := captureListener(t)
	send := func(name string) int {
		if rc := E.gated(t, nil, "sni-send", "127.0.0.1", port, name); rc == exitInconclusive {
			t.Fatalf("the unwatched helper could not connect")
		}
		select {
		case n := <-got:
			return n
		case <-time.After(3 * time.Second):
			t.Fatalf("the listener never saw the connection")
			return 0
		}
	}
	if err := E.ld.DenySNI("*.machine.sni.test"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = E.ld.UndenySNI("*.machine.sni.test") }()

	if n := send("evil.machine.sni.test"); n == 0 {
		t.Fatalf("control: switch off, an unwatched ClientHello did not arrive")
	}
	if err := E.ld.SetMachineSNI(true); err != nil {
		t.Fatalf("SetMachineSNI: %v", err)
	}
	defer func() { _ = E.ld.SetMachineSNI(false) }()
	if !E.ld.MachineSNI() {
		t.Fatalf("MachineSNI() false after turning it on")
	}
	if n := send("evil.machine.sni.test"); n != 0 {
		t.Errorf("machine SNI on: a denied ClientHello from an unwatched process arrived (%d bytes)", n)
	}
	settle()
	recMu.Lock()
	seen := false
	for _, ev := range recBuf {
		if ev.PID == 0 && ev.Target == "(sni)" && ev.Dest != nil && fmtInt(int(ev.Dest.Port)) == port && !ev.WouldDeny {
			seen = true
		}
	}
	recMu.Unlock()
	if !seen {
		t.Errorf("no (sni) event with the destination for the dropped ClientHello")
	}
	if n := send("EVIL.Machine.SNI.test"); n != 0 {
		t.Errorf("machine SNI on: an upper-case denied name arrived (%d bytes)", n)
	}
	if n := send("fine.sni.test"); n == 0 {
		t.Errorf("machine SNI on: an undenied ClientHello was dropped")
	}
	if n := send("machine.sni.test"); n == 0 {
		t.Errorf("machine SNI on: the apex of a wildcard deny was dropped")
	}
	withObserve(t, func() {
		if n := send("evil.machine.sni.test"); n == 0 {
			t.Errorf("observe: a denied ClientHello was dropped")
		}
	})
	if err := E.ld.SetMachineSNI(false); err != nil {
		t.Fatal(err)
	}
	if n := send("evil.machine.sni.test"); n == 0 {
		t.Errorf("machine SNI off again: the ClientHello did not arrive")
	}
}

// The optional capabilities are reported, never as an error.
func TestCapabilitiesReportCgroupV2AndThePathKfunc(t *testing.T) {
	c := loader.ProbeCapabilities()
	if !c.CgroupV2 || c.CgroupV2Root == "" {
		t.Errorf("capabilities = %+v: the test boxes mount cgroup v2", c)
	}
	if !c.PathKfunc {
		t.Errorf("capabilities = %+v: 6.12+ exports bpf_path_d_path", c)
	}
}
