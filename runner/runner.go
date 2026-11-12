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
	"syscall"
	"time"

	"github.com/interposed/core/enforcer"
	"github.com/interposed/core/seam"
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
	// Deny is the set of inodes the policy denies by identity. An exec event for
	// one of these is a policy deny, recorded as such. Everything else a watched
	// process is seen exec'ing is, by construction, a quarantine (an allowed
	// exec never emits an event).
	Deny map[enforcer.FileID]bool
	// Sink receives every event for audit, with Disposition set.
	Sink seam.AuditSink
	// Status is the human-readable run log. nil discards it.
	Status io.Writer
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
// tree's descendants on fork, so watching the root watches the subtree.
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
	c.logf("watching pid %d and its descendants (%s)\n", pid, posture(c.Observe))
	c.pump(ctx, ch)
	return nil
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
	proc, err := os.StartProcess(self, stubArgv, &os.ProcAttr{
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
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
	c.logf("watching %s (pid %d, %s); descendants gated by policy\n", path, pid, posture(c.Observe))

	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()
	go c.pump(pctx, ch)

	if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
		return 0, err
	}
	return waitExit(pid)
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
	}
	_ = c.Sink.Emit(ctx, ev)
}

// resolveUnknown handles a quarantine (unknown binary) exec. With no gate wired
// it stays quarantined and held. With a basic-approval gate wired, it asks for a
// plain allow/deny: an approval promotes the inode to allowed (so the agent's
// retry runs) and records allow; a refusal, timeout, or error is a deny
// (fail-closed). This is the open-core moat -- no identity, no escalation.
func (c Config) resolveUnknown(ctx context.Context, ev *enforcer.Event) enforcer.Disposition {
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
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGSTOP)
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
