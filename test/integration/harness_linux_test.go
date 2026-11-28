//go:build linux && integration

package integration

import (
	"context"
	_ "embed"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/loader"
)

//go:embed testdata/helper.c
var helperSrc []byte

// env is the shared fixture for the kernel layer: a live loader (attached), a
// compiled helper binary, and a denied / allowed loopback endpoint.
type env struct {
	ld         *loader.Loader
	helper     string
	tmp        string
	deniedIP   string
	deniedPort int
	allowedIP  string
	allowedPt  int
	events     chan *enforcer.Event
}

var E *env

func TestMain(m *testing.M) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "integration: must run as root with a BPF-LSM kernel; skipping")
		os.Exit(0)
	}
	e, cleanup, err := setup()
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration setup failed:", err)
		if cleanup != nil {
			cleanup()
		}
		os.Exit(1)
	}
	E = e
	code := m.Run()
	cleanup()
	os.Exit(code)
}

func setup() (*env, func(), error) {
	tmp, err := os.MkdirTemp("", "coretest")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { os.RemoveAll(tmp) }

	// Compile the helper.
	src := filepath.Join(tmp, "helper.c")
	if err := os.WriteFile(src, helperSrc, 0o644); err != nil {
		return nil, cleanup, err
	}
	helper := filepath.Join(tmp, "helper")
	cc := "cc"
	if _, err := exec.LookPath(cc); err != nil {
		cc = "gcc"
	}
	out, err := exec.Command(cc, "-O2", "-o", helper, src, "-lpthread").CombinedOutput()
	if err != nil {
		return nil, cleanup, fmt.Errorf("compile helper: %v\n%s", err, out)
	}

	// Denied + allowed loopback endpoints (real listeners, so an ungated connect
	// would succeed and a gated one fails with EPERM).
	dl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, cleanup, err
	}
	al, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		dl.Close()
		return nil, cleanup, err
	}
	go acceptLoop(dl)
	go acceptLoop(al)
	oldCleanup := cleanup
	cleanup = func() { dl.Close(); al.Close(); oldCleanup() }
	_, dps, _ := net.SplitHostPort(dl.Addr().String())
	_, aps, _ := net.SplitHostPort(al.Addr().String())
	dp := mustPort(dps)
	ap := mustPort(aps)

	// Load + attach the enforcer.
	ld, err := loader.New()
	if err != nil {
		return nil, cleanup, fmt.Errorf("loader.New: %w", err)
	}
	oc2 := cleanup
	cleanup = func() { ld.Close(); oc2() }

	// Baseline posture: ENFORCE, egress default ALLOW so only explicit denies
	// block (surgical, so a watched helper's unrelated traffic is unaffected).
	if err := ld.SetObserveMode(false); err != nil {
		return nil, cleanup, err
	}
	if err := ld.DefaultEgress(true); err != nil {
		return nil, cleanup, err
	}
	if err := ld.DenyEgress(net.ParseIP("127.0.0.1"), uint16(dp)); err != nil {
		return nil, cleanup, err
	}

	// Pump events (drained; individual tests can inspect if needed).
	ch := make(chan *enforcer.Event, 256)
	ctx, cancel := context.WithCancel(context.Background())
	oc3 := cleanup
	cleanup = func() { cancel(); oc3() }
	if err := ld.Start(ctx, ch); err != nil {
		return nil, cleanup, err
	}
	go func() {
		for ev := range ch {
			recordEvent(ev)
		}
	}()

	return &env{
		ld: ld, helper: helper, tmp: tmp,
		deniedIP: "127.0.0.1", deniedPort: dp,
		allowedIP: "127.0.0.1", allowedPt: ap,
		events: ch,
	}, cleanup, nil
}

func acceptLoop(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.Close()
	}
}

func mustPort(s string) int {
	var p int
	fmt.Sscanf(s, "%d", &p)
	return p
}

// gated starts the helper (which stops itself), runs prep(pid) while it is
// stopped (watch it, deny something, etc.), resumes it, and returns the
// helper's exit code. Exit 42 = the action was blocked by enforcement.
func (e *env) gated(t *testing.T, prep func(pid uint32), args ...string) int {
	t.Helper()
	return e.gatedFiles(t, prep, nil, args...)
}

// gatedFiles is gated with extra files the helper inherits as fd 3, 4, ...
func (e *env) gatedFiles(t *testing.T, prep func(pid uint32), extra []*os.File, args ...string) int {
	t.Helper()
	full := append([]string{e.helper}, args...)
	attr := &os.ProcAttr{Files: append([]*os.File{os.Stdin, os.Stdout, os.Stderr}, extra...)}
	proc, err := os.StartProcess(e.helper, full, attr)
	if err != nil {
		t.Fatalf("start helper: %v", err)
	}
	pid := proc.Pid

	// Wait for the self-SIGSTOP.
	var ws syscall.WaitStatus
	if err := waitStopped(pid, &ws); err != nil {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("waiting for helper stop: %v", err)
	}
	if !ws.Stopped() {
		t.Fatalf("helper did not stop (status %v)", ws)
	}

	if prep != nil {
		prep(uint32(pid))
	}

	// Resume and wait for exit.
	if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
		t.Fatalf("SIGCONT: %v", err)
	}
	for {
		_, err := syscall.Wait4(pid, &ws, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			t.Fatalf("wait4: %v", err)
		}
		break
	}
	if ws.Signaled() {
		t.Fatalf("helper killed by signal %v", ws.Signal())
	}
	return ws.ExitStatus()
}

func waitStopped(pid int, ws *syscall.WaitStatus) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		wpid, err := syscall.Wait4(pid, ws, syscall.WUNTRACED, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if wpid == pid && (ws.Stopped() || ws.Exited()) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for stop")
		}
	}
}

func (e *env) watch(pid uint32)       { _ = e.ld.Watch(pid) }
func (e *env) watchEgress(pid uint32) { _ = e.ld.WatchEgress(pid) }

// copyExec copies /bin/true into tmp as a fresh inode we can deny or allow
// without touching any system binary.
func (e *env) payload(t *testing.T, name string) string {
	t.Helper()
	dst := filepath.Join(e.tmp, name)
	data, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Skipf("no /bin/true to copy: %v", err)
	}
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	return dst
}

func (e *env) dataFile(t *testing.T, name, content string) string {
	t.Helper()
	dst := filepath.Join(e.tmp, name)
	if err := os.WriteFile(dst, []byte(content), 0o644); err != nil {
		t.Fatalf("write data file: %v", err)
	}
	return dst
}

func (e *env) dport() string { return fmt.Sprintf("%d", e.deniedPort) }
func (e *env) aport() string { return fmt.Sprintf("%d", e.allowedPt) }

func (e *env) fileID(t *testing.T, path string) enforcer.FileID {
	t.Helper()
	id, err := compile.StatResolver(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return id
}

func fmtInt(i int) string { return fmt.Sprintf("%d", i) }

const (
	exitBlocked      = 42
	exitOK           = 0
	exitInconclusive = 3 // helper could not run the primitive (e.g. io_uring off): skip, never pass
)
