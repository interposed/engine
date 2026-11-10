//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/interposed/core/compile"
	"github.com/interposed/core/enforcer"
	"github.com/interposed/core/loader"
	"github.com/interposed/core/policy"
	"github.com/interposed/core/runner"
	"github.com/interposed/core/seam/defaults"
)

// runCmd implements `interposed run`: load a policy, attach the BPF-LSM floor,
// watch a target process tree, and stream audit. Allowed binaries run, denied
// binaries are blocked, and an unknown binary (not in the allow or deny list) is
// quarantined -- blocked fail-closed and recorded, held pending resolution.
// Resolving a quarantined item (allow/deny/escalate by an actor) is a separate
// layer and not in this open binary. Machine-level only; needs root and a
// BPF-LSM kernel.
func runCmd(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var (
		observe = fs.Bool("observe", false, "OBSERVE posture: record would-denies, block nothing")
		pid     = fs.Int("pid", 0, "attach to an already-running process tree by pid, instead of spawning a command")
	)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `usage:
  interposed run [flags] <policy.yaml> -- <command> [args...]   enforce a policy on a command and its descendants
  interposed run [flags] --pid <pid> <policy.yaml>              enforce a policy on an existing process tree

flags:
  --observe        record-only posture (block nothing)
  --pid <pid>      attach to an existing tree instead of spawning

Allowed binaries run; denied binaries are blocked; an unknown binary is
quarantined (blocked, recorded, held). Audit is JSON on stdout; the run log is
on stderr.
`)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) < 1 {
		fs.Usage()
		return 2
	}
	policyPath := rest[0]
	cmdArgs := rest[1:] // anything after the policy path is the command
	// Flags parse only up to the first positional (the policy path), so a `--`
	// separator before the command survives as a literal; drop it.
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "interposed run: must run as root on a BPF-LSM kernel")
		return 1
	}
	if *pid == 0 && len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "interposed run: need a command (after --) or --pid <pid> to enforce against")
		return 2
	}
	if *pid != 0 && len(cmdArgs) > 0 {
		fmt.Fprintln(os.Stderr, "interposed run: give a command or --pid, not both")
		return 2
	}

	p, err := policy.Load(policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
		return 1
	}
	me, err := compile.Compile(p, compile.StatResolver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: compile policy: %v\n", err)
		return 1
	}
	for _, u := range me.Unresolved {
		fmt.Fprintf(os.Stderr, "interposed run: warning: exec rule path not on disk, skipped: %s\n", u)
	}

	ld, err := loader.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: load enforcer: %v\n", err)
		return 1
	}
	defer ld.Close()

	deferred, err := ld.Program(me)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: program policy: %v\n", err)
		return 1
	}
	for _, r := range deferred {
		fmt.Fprintf(os.Stderr, "interposed run: note: egress rule needs name/CIDR resolution, not programmed: %+v\n", r)
	}

	deny := map[enforcer.FileID]bool{}
	for id, bits := range me.Verdicts {
		if bits&compile.Denied != 0 {
			deny[id] = true
		}
	}

	obs := *observe || p.Posture == policy.Observe

	cfg := runner.Config{
		Backend: ld,
		Observe: obs,
		Deny:    deny,
		Sink:    defaults.NewOCSFSink(os.Stdout),
		Status:  os.Stderr,
		Resolve: compile.StatResolver,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(os.Stderr, "interposed: policy %q loaded (%d allowed + %d denied inodes, %s)\n",
		p.Name, countBit(me.Verdicts, compile.AllowExec), len(deny), postureWord(obs))

	if *pid != 0 {
		if err := cfg.Attach(ctx, uint32(*pid)); err != nil {
			fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
			return 1
		}
		return 0
	}
	code, err := cfg.Supervise(ctx, cmdArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
		return 1
	}
	return code
}

func postureWord(observe bool) string {
	if observe {
		return "observe"
	}
	return "enforce"
}

func countBit(m map[enforcer.FileID]uint32, bit uint32) int {
	n := 0
	for _, v := range m {
		if v&bit != 0 {
			n++
		}
	}
	return n
}
