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
		approve = fs.Bool("approve", true, "on an unknown (quarantined) binary, prompt to allow/deny on the terminal; off, or no terminal, holds it")
	)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `usage:
  interposed run [flags] <policy.yaml> -- <command> [args...]   enforce a policy on a command and its descendants
  interposed run [flags] --pid <pid> <policy.yaml>              enforce a policy on an existing process tree

flags:
  --observe        record-only posture (block nothing)
  --pid <pid>      attach to an existing tree instead of spawning
  --approve        prompt allow/deny on an unknown binary (default on; needs a
                   terminal). Off, or no terminal: unknown binaries are held.

Allowed binaries run; denied binaries are blocked; an unknown binary is
quarantined (blocked, recorded, held) -- or, with --approve on a terminal,
resolved by a basic allow/deny prompt. Audit is JSON on stdout; the run log is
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
	if len(deferred) > 0 {
		// Resolve-at-load: program the current addresses of every host rule.
		// Wildcards come back unresolvable by design; they are covered below
		// by the DNS observer (allow) and the SNI deny set (deny).
		_, failed, err := ld.ResolveAndProgram(deferred, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "interposed run: program host rules: %v\n", err)
			return 1
		}
		for _, r := range failed {
			fmt.Fprintf(os.Stderr, "interposed run: warning: egress host %q did not resolve; rule not programmed (unreachable under default-deny)\n", r.Host)
		}
		// Every ALLOWED name also feeds the in-kernel DNS observer, so the
		// addresses a watched process actually resolves are learned as they
		// appear: wildcards become enforceable and TTL churn needs no
		// userspace refresh. A wildcard DENY has no kernel form (there is no
		// address set to deny); it is enforced at the policy decision layer
		// (DecideEgress/DecideURL), so say so rather than stay silent.
		for _, r := range deferred {
			switch r.Action {
			case policy.Allow:
				if err := ld.AllowName(r.Host); err != nil {
					fmt.Fprintf(os.Stderr, "interposed run: warning: observer pattern %q: %v\n", r.Host, err)
				}
			case policy.Deny:
				// Deny names also land in the SNI deny set: exact names gain
				// depth beyond their resolved addresses (shared-CDN case),
				// and a wildcard deny - which has no address set at all -
				// becomes kernel-enforceable at the TLS layer (best-effort:
				// ECH/QUIC bypass it; the address floor is the backstop).
				if err := ld.DenySNI(r.Host); err != nil {
					fmt.Fprintf(os.Stderr, "interposed run: warning: sni deny %q: %v\n", r.Host, err)
				}
			}
		}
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
	// Basic approval (the open-core moat): on an unknown binary, prompt to
	// allow/deny on the terminal. Only in enforce posture (observe holds
	// nothing) and only when stdin is a real terminal; otherwise the unknown
	// stays quarantined (held), which is the safe non-interactive default.
	if *approve && !obs {
		if isTerminal(os.Stdin) {
			cfg.Gate = newPromptGate(os.Stdin, os.Stderr)
		} else {
			fmt.Fprintln(os.Stderr, "interposed run: --approve set but stdin is not a terminal; unknown binaries are held (quarantined)")
		}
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
