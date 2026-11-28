//go:build unix

// Package runner drives a loaded enforcer as a live, machine-level policy run:
// it watches a target process tree, pumps enforcement events to the audit sink,
// and labels each exec decision with its disposition. The kernel floor has
// already enforced the decision by the time an event arrives (a BPF-LSM hook
// decides and returns, then emits), so the runner never blocks a syscall on a
// human: it records what happened.
//
// Dispositions the runner records:
//   - allow       the binary is in the policy allow list (a watched allowed exec
//     does not even emit; the kernel returns before that), OR an unknown binary
//     a basic approval let through (see below).
//   - deny        the binary is in the policy deny list; the kernel refused it,
//     OR a basic approval refused an unknown binary.
//   - quarantine  an unknown binary -- not in allow or deny -- a watched process
//     attempted, with no approval gate wired. The kernel refused it fail-closed
//     and it is held, pending resolution.
//
// Basic approval (the open-core moat): if a Config.Gate is wired, an unknown
// (quarantine) binary is resolved in-session by a plain allow/deny prompt -- a
// y/n in the CLI, a button in a UI -- via the seam.ApprovalGate contract. An
// approval calls Backend.AllowExec on the inode so the agent's RETRY runs (the
// kernel already blocked the first attempt fail-closed; a decision on a human
// cannot un-block a syscall already returned); a refusal, timeout, or error is
// a deny (fail-closed). No gate wired -> the item stays quarantined, held. This
// is intentionally basic: no PIN, no hardware ceremony, no identity, no
// multi-user, no escalation. Those (a hardware consent ceremony, an authority
// check that makes a decision permanent by writing policy, and escalate --
// delegating the decision to another enrolled decision-maker) ride the identity
// plane and live in the composed (proprietary) stack, not here. The open core
// carries the enforcement floor, the quarantine state, the basic approval, and
// the audit records a richer layer consumes.
//
// Scope: machine-level. The runner keys on the watched-pid set and carries no
// per-agent identity. Per-identity (agent-level) policy arrives with the aauth
// identity seam and is not in the open core.
package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/seam"
)

// StubSentinel is the hidden first argument of the re-exec trampoline. The
// command's own binary spawns a copy of itself with this sentinel so the
// trampoline can stop itself (letting the supervisor add it to the watch set
// while it is stopped, before it execs anything) and then exec the real target.
const StubSentinel = "__interposed_runstub"

// Backend is the enforcer surface the runner drives: the portable Enforcer plus
// the one identity-keyed control the loader adds. The BPF loader satisfies it;
// the no-op enforcer satisfies it so the loop is unit-testable without a kernel.
type Backend interface {
	enforcer.Enforcer
	// AllowExec marks an inode allowed to exec. The runner uses it only to allow
	// the entry command the operator explicitly launched; everything that
	// command then execs is subject to policy.
	AllowExec(enforcer.FileID) error
}

// Config is the wiring for one run. Backend, Sink and Resolve are required; the
// rest take safe defaults.
type Config struct {
	Backend Backend
	// Observe runs in OBSERVE posture: every computed deny is recorded and
	// allowed through. Nothing is held; the run only records.
	Observe bool
	// Guard runs in GUARD posture: denies block exactly as in enforce, but an
	// unknown binary is denied silently instead of quarantined - no approval
	// plane, nothing held, Gate never consulted. The frictionless way to run
	// an agent against hard rules with no human in the loop.
	Guard bool
	// Deny is the set of inodes the policy denies by identity. An exec event for
	// one of these is a policy deny, recorded as such. Everything else a watched
	// process is seen exec'ing is, by construction, a quarantine (an allowed
	// exec never emits an event).
	Deny map[enforcer.FileID]bool
	// Sink receives every event for audit, with Disposition set.
	Sink seam.AuditSink
	// Status is the human-readable run log. nil discards it.
	Status io.Writer
	// ChildStdout is the file the supervised child's stdout is wired to. It must
	// NOT be the audit sink's descriptor, or the child could forge audit
	// records. nil defaults to the parent's stderr (audit stays on a stdout the
	// child never holds).
	ChildStdout *os.File
	// ChildStdin is the file the supervised child's stdin is wired to. It should
	// NOT be the operator's terminal, or the child could read or race the
	// approval prompt's keystrokes. nil defaults to /dev/null (falling back to
	// the parent's stdin only if /dev/null cannot be opened). TIOCSTI injection
	// is a separate, kernel-gated concern (dev.tty.legacy_tiocsti).
	ChildStdin *os.File
	// Resolve maps a path to its inode identity (compile.StatResolver in the
	// CLI; a fake in tests).
	Resolve func(string) (enforcer.FileID, error)
	// Gate, when non-nil, resolves a quarantined (unknown) exec with a basic
	// allow/deny approval -- the open-core moat. It is consulted ONLY for the
	// quarantine case (never for a policy allow or deny, which are already
	// decided). An approval allows the inode (so a retry runs) and records
	// DispAllow; a refusal/timeout/error records DispDeny (fail-closed). Nil
	// keeps the item quarantined and held. The reference gate is a TTY y/n
	// prompt; a hardware/identity-aware gate plugs in at a higher tier.
	Gate seam.ApprovalGate
	// Limits are resource ceilings (setrlimit) applied to the supervised tree at
	// spawn, inherited across the target's exec. Empty applies nothing. Only the
	// Supervise path can apply them; --pid attaches to an existing tree whose
	// limits are already fixed.
	Limits Rlimits
	// Cgroup are cgroup v2 resource ceilings applied per run via a transient
	// cgroup the supervisor creates and joins the tree into before it execs.
	// Empty applies nothing. Like Limits, only the Supervise path applies them.
	Cgroup CgroupLimits
}

func (c Config) withDefaults() (Config, error) {
	switch {
	case c.Backend == nil:
		return c, errors.New("runner: nil backend")
	case c.Sink == nil:
		return c, errors.New("runner: nil audit sink")
	case c.Resolve == nil:
		return c, errors.New("runner: nil path resolver")
	}
	if c.Status == nil {
		c.Status = io.Discard
	}
	if c.Deny == nil {
		c.Deny = map[enforcer.FileID]bool{}
	}
	return c, nil
}

// Attach enforces the loaded policy against an already-running process tree
// rooted at pid, until ctx is cancelled. The watched bit propagates to the
// tree's descendants on fork; its already-running descendants are enumerated
// and watched at attach, and later forks propagate, so the whole subtree is covered.
func (c Config) Attach(ctx context.Context, pid uint32) error {
	c, err := c.withDefaults()
	if err != nil {
		return err
	}
	if err := c.Backend.SetObserveMode(c.Observe); err != nil {
		return err
	}
	ch := make(chan *enforcer.Event, 256)
	if err := c.Backend.Start(ctx, ch); err != nil {
		return err
	}
	if err := c.Backend.Watch(pid); err != nil {
		return err
	}
	// Fork propagation only covers forks AFTER the watch is set, so the root's
	// already-running descendants must be watched explicitly or they run
	// ungated. Walk the existing tree and watch each uniquely; once a parent is
	// watched, in-kernel fork propagation covers its later forks, so a second
	// pass converges on anything that raced the first.
	seen := map[uint32]bool{pid: true}
	avail := true
	for pass := 0; pass < 2; pass++ {
		ds, ok := descendantPIDs(pid, seen)
		avail = avail && ok
		for _, d := range ds {
			if err := c.Backend.Watch(d); err != nil {
				return err
			}
		}
	}
	if !avail {
		c.logf("warning: cannot enumerate existing descendants (kernel /proc children unavailable); only pid %d and its future forks are watched\n", pid)
	}
	c.logf("watching pid %d and %d existing descendants (%s)\n", pid, len(seen)-1, posture(c.Observe))
	c.pump(ctx, ch)
	return nil
}

// RunAmbient enforces the loaded policy machine-wide until ctx is cancelled.
// Unlike Attach it watches no pid itself: an external adopter (the ambient
// sweep + exec-feeder) calls Backend.Watch for the processes that enter scope -
// interactive shells and their descendants under machine level, named agent
// binaries under agent level. RunAmbient starts the enforcer and pumps the
// event ring, so every watched process that execs an unknown binary, or whose
// egress/file action is denied, is decided by the SAME policy path as a
// supervised run. It blocks until ctx ends. The Backend is the shared enforcer;
// the caller passes its Watch method to the sweep.
func (c Config) RunAmbient(ctx context.Context) error {
	c, err := c.withDefaults()
	if err != nil {
		return err
	}
	if err := c.Backend.SetObserveMode(c.Observe); err != nil {
		return err
	}
	ch := make(chan *enforcer.Event, 256)
	if err := c.Backend.Start(ctx, ch); err != nil {
		return err
	}
	c.logf("ambient enforcement live (%s); watch set driven by the adopt sweep\n", posture(c.Observe))
	c.pump(ctx, ch)
	return nil
}

// descendantPIDs returns the live descendant tgids of root not already in seen,
// walking /proc/<pid>/task/<tid>/children breadth-first and marking each in seen
// so repeated passes do not double-count. The bool is false when the kernel does
// not expose the children list (no CONFIG_PROC_CHILDREN, or no /proc), so the
// caller can warn that enumeration was unavailable rather than claim full
// coverage. Best-effort: processes that exit mid-walk are skipped.
func descendantPIDs(root uint32, seen map[uint32]bool) ([]uint32, bool) {
	var out []uint32
	avail := false
	queue := []uint32{root}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		taskDir := fmt.Sprintf("/proc/%d/task", p)
		tids, err := os.ReadDir(taskDir)
		if err != nil {
			continue
		}
		for _, tid := range tids {
			data, err := os.ReadFile(taskDir + "/" + tid.Name() + "/children")
			if err != nil {
				continue // this task's children list is unreadable
			}
			avail = true // the children interface exists on this kernel
			for _, f := range strings.Fields(string(data)) {
				var c uint32
				if _, err := fmt.Sscanf(f, "%d", &c); err != nil || c == 0 || seen[c] {
					continue
				}
				seen[c] = true
				out = append(out, c)
				queue = append(queue, c)
			}
		}
	}
	return out, avail
}

// Supervise spawns argv under the policy, watches it, and runs until it exits,
// returning its exit code. The entry command is allowed to exec (the operator
// launched it on purpose); everything it then execs is subject to policy.
func (c Config) Supervise(ctx context.Context, argv []string) (int, error) {
	c, err := c.withDefaults()
	if err != nil {
		return 0, err
	}
	if len(argv) == 0 {
		return 0, errors.New("runner: empty command")
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return 0, fmt.Errorf("runner: %w", err)
	}
	if id, err := c.Resolve(path); err == nil && !id.Zero() {
		if err := c.Backend.AllowExec(id); err != nil {
			return 0, fmt.Errorf("runner: allow entry %s: %w", path, err)
		}
	}
	if err := c.Backend.SetObserveMode(c.Observe); err != nil {
		return 0, err
	}
	ch := make(chan *enforcer.Event, 256)
	if err := c.Backend.Start(ctx, ch); err != nil {
		return 0, err
	}

	self, err := os.Executable()
	if err != nil {
		return 0, err
	}
	stubArgv := append([]string{self, StubSentinel, path}, argv[1:]...)
	// The supervised child must NOT inherit the audit stream. The audit sink
	// writes to the parent's stdout; a child that shared that descriptor could
	// forge records byte-identical to the enforcer's. So the child's stdout is
	// redirected to the parent's stderr (structured audit on stdout, which the
	// child never holds; the child's own output joins the run log on stderr).
	childOut := c.ChildStdout
	if childOut == nil {
		childOut = os.Stderr
	}
	// The child's stdin is NOT the operator's terminal: the approval prompt
	// reads the operator's stdin, and a child sharing it could read or race the
	// y/n keystroke. Default to /dev/null.
	childIn := c.ChildStdin
	if childIn == nil {
		if devnull, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0); err == nil {
			defer devnull.Close()
			childIn = devnull
		} else {
			childIn = os.Stdin
		}
	}
	// Carry resource limits to the trampoline through the environment; it applies
	// the rlimits and (if a cgroup is in play) enters a cgroup namespace just
	// before exec so the target inherits them. Env is left nil (inherit the
	// parent's) when nothing is set.
	childEnv := []string(nil)
	if !c.Limits.Empty() || !c.Cgroup.Empty() {
		childEnv = os.Environ()
		if !c.Limits.Empty() {
			childEnv = append(childEnv, limitsEnv+"="+c.Limits.encode())
		}
		if !c.Cgroup.Empty() {
			childEnv = append(childEnv, cgroupEnv+"=1")
		}
	}
	proc, err := os.StartProcess(self, stubArgv, &os.ProcAttr{
		Files: []*os.File{childIn, childOut, os.Stderr},
		Env:   childEnv,
		// Put the child in its own session and process group: it no longer
		// shares the enforcer's controlling terminal, so a terminal-generated
		// signal (SIGINT/SIGQUIT to the foreground group) cannot reach and kill
		// the enforcer through the shared session.
		Sys: &syscall.SysProcAttr{Setsid: true},
	})
	if err != nil {
		return 0, fmt.Errorf("runner: spawn: %w", err)
	}
	pid := proc.Pid

	var ws syscall.WaitStatus
	if err := waitStopped(pid, &ws); err != nil {
		_ = proc.Kill()
		return 0, fmt.Errorf("runner: waiting for trampoline stop: %w", err)
	}
	if err := c.Backend.Watch(uint32(pid)); err != nil {
		_ = proc.Kill()
		return 0, err
	}

	// Resource cgroup: create a transient cgroup v2 and join the (stopped) tree
	// into it before it resumes, so the whole tree is confined before the target
	// execs and before any descendant forks. Fail-closed: if the cgroup cannot be
	// created or joined, refuse the run rather than let a tree that asked for a
	// cap run uncapped.
	var cg *cgroupRun
	if !c.Cgroup.Empty() {
		runID := fmt.Sprintf("run-%d-%d", pid, time.Now().UnixNano())
		cg, err = newCgroupRun(runID, c.Cgroup)
		if err != nil {
			_ = proc.Kill()
			return 0, fmt.Errorf("runner: %w", err)
		}
		defer cg.close()
		if err := cg.join(pid); err != nil {
			_ = proc.Kill()
			return 0, fmt.Errorf("runner: %w", err)
		}
	}

	c.logf("watching %s (pid %d, %s); descendants gated by policy\n", path, pid, posture(c.Observe))

	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()
	go c.pump(pctx, ch)

	if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
		return 0, err
	}
	code, werr := waitExit(pid)
	if cg != nil {
		c.logf("%s", cg.summary())
	}
	return code, werr
}

// pump delivers events to the sink and routes escalations until ctx is
// cancelled or the channel closes.
func (c Config) pump(ctx context.Context, ch <-chan *enforcer.Event) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			c.handle(ctx, ev)
		}
	}
}

func (c Config) handle(ctx context.Context, ev *enforcer.Event) {
	if ev.Learned {
		// A learn-plane event is a record of what an UNWATCHED workload did.
		// It must never reach the verdict path below: classifying it would
		// quarantine it, and a quarantine can open an approval that grants the
		// inode. Record it and stop - in every posture, so a posture flip that
		// races the kernel learn switch still cannot turn a record into a hold.
		ev.Disposition = enforcer.DispLearned
		_ = c.Sink.Emit(ctx, ev)
		return
	}
	if ev.Kind == enforcer.KindExec {
		switch {
		case c.Observe:
			ev.Disposition = enforcer.DispObserve
		case classify(ev, c.Deny) == outDenied:
			ev.Disposition = enforcer.DispDeny
			c.logf("deny       exec pid=%d %s\n", ev.PID, ev.Target)
		default:
			ev.Disposition = c.resolveUnknown(ctx, ev)
		}
	} else if ev.Disposition == "" {
		// A non-exec event is emitted by the backend only when the action was
		// DENIED (enforce posture) or computed as a deny and allowed through
		// (observe posture, WouldDeny set); an allowed action never emits.
		// Restore that implicit verdict so the audit can never claim "allow"
		// for a kernel-denied operation (audit finding
		// core:audit-stream:nonexec-deny-labeled-allow, run-4; the live
		// symptom was a file.delete EPERM printed as decision allow).
		if ev.WouldDeny {
			ev.Disposition = enforcer.DispObserve
		} else {
			ev.Disposition = enforcer.DispDeny
		}
	}
	_ = c.Sink.Emit(ctx, ev)
}

// resolveUnknown handles a quarantine (unknown binary) exec. With no gate wired
// it stays quarantined and held. With a basic-approval gate wired, it asks for a
// plain allow/deny: an approval promotes the inode to allowed (so the agent's
// retry runs) and records allow; a refusal, timeout, or error is a deny
// (fail-closed). This is the open-core moat -- no identity, no escalation.
func (c Config) resolveUnknown(ctx context.Context, ev *enforcer.Event) enforcer.Disposition {
	if c.Guard {
		// GUARD posture: the unknown is a silent deny, never a hold and never
		// a ceremony - even when a Gate is wired, it is not consulted.
		c.logf("deny       exec pid=%d %s (guard: unknown binary)\n", ev.PID, ev.Target)
		return enforcer.DispDeny
	}
	if c.Gate == nil {
		c.logf("quarantine exec pid=%d %s (unknown: blocked, held pending resolution)\n", ev.PID, ev.Target)
		return enforcer.DispQuarantine
	}
	dec, err := c.Gate.Decide(ctx, seam.ApprovalRequest{
		Principal: seam.Anonymous(ev.PID),
		Kind:      ev.Kind,
		Target:    ev.Target,
		Reason:    "unknown binary: not in the allow or deny list",
	})
	if err != nil || dec != enforcer.DecisionAllow {
		// A refused, timed-out, or errored ceremony is a deny. Fail-closed.
		c.logf("deny       exec pid=%d %s (approval declined)\n", ev.PID, ev.Target)
		return enforcer.DispDeny
	}
	if err := c.Backend.AllowExec(ev.FileID); err != nil {
		// Approved, but the grant did not take: keep it blocked rather than
		// claim an allow we could not apply.
		c.logf("deny       exec pid=%d %s (approved, but allow-exec failed: %v)\n", ev.PID, ev.Target, err)
		return enforcer.DispDeny
	}
	c.logf("allow      exec pid=%d %s (approved; inode now allowed, retry will run)\n", ev.PID, ev.Target)
	return enforcer.DispAllow
}

// outcome is how an exec event is treated.
type outcome int

const (
	outDenied     outcome = iota // policy deny-by-identity, or no stable identity (memfd/unlinked): a permanent deny
	outQuarantine                // unknown binary a watched process attempted: held pending resolution
)

// classify decides an exec event. An allowed exec never reaches userspace (the
// kernel returns before emitting), so any emitted exec is either a denied inode,
// an inode-less binary (which cannot be allowed and so is a permanent deny), or
// an unknown binary (the quarantine case).
func classify(ev *enforcer.Event, deny map[enforcer.FileID]bool) outcome {
	if ev.FileID.Zero() || deny[ev.FileID] {
		return outDenied
	}
	return outQuarantine
}

func (c Config) logf(format string, a ...any) {
	fmt.Fprintf(c.Status, format, a...)
}

func posture(observe bool) string {
	if observe {
		return "observe posture"
	}
	return "enforce posture"
}

// RunStub is the re-exec trampoline. The command's main dispatches here when its
// first argument is StubSentinel; args is everything after the sentinel, with
// args[0] the resolved target path. It stops itself so the supervisor can watch
// it, then (on SIGCONT) execs the target in place. It never returns on success.
func RunStub(args []string) {
	if len(args) == 0 {
		os.Exit(2)
	}
	// Apply resource limits (if any) before exec, so the target and its
	// descendants inherit them. A limit that cannot be set is fatal here rather
	// than silently running the target uncapped.
	if enc := os.Getenv(limitsEnv); enc != "" {
		if err := decodeRlimits(enc).apply(); err != nil {
			fmt.Fprintf(os.Stderr, "interposed: apply limits: %v\n", err)
			os.Exit(126)
		}
	}
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGSTOP)
	// Resumed by the supervisor, now joined into the run cgroup. Enter a new
	// cgroup namespace so the tree sees its own cgroup as the namespace root and
	// the kernel refuses any attempt to migrate out to an ancestor cgroup
	// (escaping the resource cap). Fatal if it cannot be set, rather than run the
	// target able to escape.
	if os.Getenv(cgroupEnv) != "" {
		if err := enterCgroupNamespace(); err != nil {
			fmt.Fprintf(os.Stderr, "interposed: enter cgroup namespace: %v\n", err)
			os.Exit(126)
		}
	}
	err := syscall.Exec(args[0], args, os.Environ())
	fmt.Fprintf(os.Stderr, "interposed: exec %s: %v\n", args[0], err)
	os.Exit(127)
}

// waitStopped blocks until pid reports a group-stop (the trampoline's SIGSTOP)
// or exits.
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
			if ws.Exited() {
				return fmt.Errorf("process exited before stop (status %d)", ws.ExitStatus())
			}
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for stop")
		}
	}
}

// waitExit blocks until pid exits and returns its exit code (128+signal if it
// was killed by a signal).
func waitExit(pid int) (int, error) {
	var ws syscall.WaitStatus
	for {
		_, err := syscall.Wait4(pid, &ws, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if ws.Exited() {
			return ws.ExitStatus(), nil
		}
		if ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
	}
}
