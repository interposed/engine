//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/loader"
	"github.com/interposed/engine/policy"
	"github.com/interposed/engine/runner"
	"github.com/interposed/engine/seam/defaults"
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
		observe   = fs.Bool("observe", false, "OBSERVE posture: record would-denies, block nothing")
		pid       = fs.Int("pid", 0, "attach to an already-running process tree by pid, instead of spawning a command")
		approve   = fs.Bool("approve", true, "on an unknown (quarantined) binary, prompt to allow/deny on the terminal; off, or no terminal, holds it")
		policyKey = fs.String("policy-key", "", "require the policy to carry a valid detached ed25519 signature (<policy>.sig) verifying against this PEM public key; refuse to start otherwise")
		profile   = fs.String("profile", "", "select a named profile from the policy's `profiles:` map; empty uses the base policy")
		limitsCfg = fs.String("limits-config", "", "path to a machine-level limits file (same fields as the policy limits: block) applied as a resource-limit ceiling to every run; default reads "+policy.DefaultMachineLimitsPath+" if present, else machine limits are off")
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
  --policy-key <pub.pem>
                   require a valid detached signature (<policy>.sig) against this
                   ed25519 public key before loading; refuse to start otherwise.
                   Provenance, not tamper-resistance (docs/SIGNING.md).
  --profile <name> select a named profile from the policy's profiles: map
                   (an unknown name falls back to the base policy, never to allow).
  --limits-config <path>
                   machine-level limits file (same fields as limits:) applied as
                   a ceiling to every run. Default: read /etc/interposed/limits.yaml
                   if present, else machine limits are off. A policy may lower the
                   ceiling per run but never raise it.

A policy may carry a limits: block. The rlimit tier (cpu_seconds, memory_bytes,
file_size_bytes, open_files, processes) is applied with setrlimit. The cgroup v2
tier (memory_max_bytes, pids_max, cpu_percent) is applied per run via a transient
cgroup (per-tree and accurate; needs a cgroup v2 host). A machine-level limits
file sets a ceiling over every run on the box (off unless present); the per-run
policy limits can only tighten it further.

Allowed binaries run; denied binaries are blocked; an unknown binary is
quarantined (blocked, recorded, held) -- or, with --approve on a terminal,
resolved by a basic allow/deny prompt. In GUARD posture (posture: guard in the
policy) denies block exactly as in enforce, but an unknown binary is denied
silently: no hold, no prompt, no approval path -- rules without friction, for
unattended agent runs. Audit is JSON on stdout; the run log is on stderr.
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

	// --policy-key requires a verified signature before the policy is loaded, so
	// the enforcer never programs an unverified policy. Without it, the policy is
	// a trusted local file (the open-core default). Signing is provenance, not
	// tamper-resistance: a hostile root can still bypass it (see docs/SIGNING.md).
	var (
		p   *policy.Policy
		err error
	)
	if *policyKey != "" {
		pubPEM, rerr := os.ReadFile(*policyKey)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "interposed run: policy key: %v\n", rerr)
			return 1
		}
		src := defaults.SignedFilePolicySource{Path: policyPath, PubPEM: pubPEM}
		p, err = src.Load(context.Background())
		if err != nil {
			fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "interposed: policy signature VERIFIED against %s\n", *policyKey)
	} else {
		p, err = policy.Load(policyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
			return 1
		}
	}
	var cfgLimits runner.Rlimits
	var cgLimits runner.CgroupLimits
	// Select a named profile (a sub-policy) if asked. An unknown name falls back
	// to the base policy (never to allow); warn so a typo is not silent.
	if *profile != "" {
		sel := p.Profile(*profile)
		if sel == p && p.Profiles[*profile] == nil {
			fmt.Fprintf(os.Stderr, "interposed run: no profile %q in policy; using the base policy\n", *profile)
		} else {
			fmt.Fprintf(os.Stderr, "interposed: profile %q selected\n", *profile)
		}
		p = sel
	}

	// Machine-level limits: a central, default-off ceiling an operator sets once
	// for the whole box (the platform's machine-wide limits toggle plugs in here),
	// orthogonal to the per-policy limits: block. The default path is read only if
	// present (absent = machine limits off); an explicit --limits-config must
	// exist, and a malformed file is fail-closed. A policy may lower the ceiling
	// per run but never raise it.
	machPath, required := policy.DefaultMachineLimitsPath, false
	if *limitsCfg != "" {
		machPath, required = *limitsCfg, true
	}
	machLimits, err := policy.LoadMachineLimits(machPath, required)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
		return 1
	}
	if machLimits != nil {
		fmt.Fprintf(os.Stderr, "interposed: machine limits ceiling applied from %s\n", machPath)
	}

	// Resource limits from the (selected) policy, tightened under the machine
	// ceiling, applied to the spawned tree. The rlimit tier (setrlimit) is the
	// portable floor; the cgroup v2 tier is per-tree and accurate where present.
	if eff := policy.TightenLimits(machLimits, p.Limits); eff != nil {
		cfgLimits = runner.Rlimits{
			CPUSeconds:    eff.CPUSeconds,
			MemoryBytes:   eff.MemoryBytes,
			FileSizeBytes: eff.FileSizeBytes,
			OpenFiles:     eff.OpenFiles,
			Processes:     eff.Processes,
		}
		cgLimits = runner.CgroupLimits{
			MemoryMaxBytes: eff.MemoryMaxBytes,
			PidsMax:        eff.PidsMax,
			CPUPercent:     eff.CPUPercent,
		}
	}

	me, err := compile.Compile(p, compile.StatResolver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: compile policy: %v\n", err)
		return 1
	}
	for _, u := range me.Unresolved {
		fmt.Fprintf(os.Stderr, "interposed run: warning: exec rule path not on disk, skipped: %s\n", u)
	}
	for _, r := range me.UnenforcedEgress {
		fmt.Fprintf(os.Stderr, "interposed run: warning: %s egress rule for %q path %q is URL-level only and is NOT enforced by this runtime (no URL gate is wired); the host connection stays open\n", r.Action, r.Host, r.Path)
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
		enforcing := !(*observe || p.Posture == policy.Observe)
		for _, r := range failed {
			// A deny-or-hold rule that could not be programmed is fail-open
			// under default-allow: the host stays reachable by address with
			// no verdict written for it. In an enforcing posture that is
			// unacceptable, so refuse to run rather than silently drop a
			// written control. The predicate tests the POSTURE-HARDENED
			// action: under guard a quarantine IS a deny, and under enforce
			// an unprogrammable hold leaves the host open un-held - both
			// fail open (run-5 findings: unresolved-quarantine-and-wildcard-
			// egress-fail-open; literal-Deny-only predicate). Under
			// default-deny the host is already unreachable, and a failed
			// allow only loses reach - both safe to warn and continue.
			if p.Effective(r.Action) != policy.Allow && p.Defaults.Egress == policy.Allow && enforcing {
				fmt.Fprintf(os.Stderr, "interposed run: egress %s host %q did not resolve and cannot be enforced under default-allow egress; refusing to run (fail-closed)\n", r.Action, r.Host)
				return 1
			}
			fmt.Fprintf(os.Stderr, "interposed run: warning: egress host %q did not resolve; rule not programmed\n", r.Host)
		}
		// Every ALLOWED name also feeds the in-kernel DNS observer, so the
		// addresses a watched process actually resolves are learned as they
		// appear: wildcards become enforceable and TTL churn needs no
		// userspace refresh. A wildcard DENY has no kernel form (there is no
		// address set to deny); it is enforced at the policy decision layer
		// (DecideEgress/DecideURL), so say so rather than stay silent.
		for _, r := range deferred {
			switch p.Effective(r.Action) { // guard: quarantine is a written deny
			case policy.Allow:
				if err := ld.AllowName(r.Host); err != nil {
					fmt.Fprintf(os.Stderr, "interposed run: warning: observer pattern %q: %v\n", r.Host, err)
				}
				// The in-kernel DNS observer learns addresses port-agnostically,
				// so a port-scoped allow becomes any-port on every address the
				// name resolves to. The resolve-at-load path still programs the
				// exact ip:port, but the learned set widens it. Say so rather
				// than silently grant a broader port scope than the author wrote.
				if r.Port != 0 {
					fmt.Fprintf(os.Stderr, "interposed run: warning: host %q is allowed on port %d, but addresses learned from the DNS observer are reachable on ANY port; use a cidr/ip rule for a hard port scope\n", r.Host, r.Port)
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
				// A wildcard deny still has no address floor: under
				// default-allow egress, plain-TCP or ECH traffic to any of
				// its addresses is unenforced, which is fail-open for a
				// written deny. Refuse rather than run with SNI-only depth.
				if strings.Contains(r.Host, "*") && p.Defaults.Egress == policy.Allow && enforcing {
					fmt.Fprintf(os.Stderr, "interposed run: wildcard egress deny %q has no address floor under default-allow egress (SNI matching is best-effort only); refusing to run (fail-closed) - use default-deny egress or exact hosts\n", r.Host)
					return 1
				}
			case policy.Quarantine:
				// An enforce-posture HOLD on a wildcard has no kernel form
				// at all (no address set to hold, and no learned-set form of
				// a hold). Under default-allow that is a written control
				// enforced by nothing: refuse. Under default-deny the names
				// are unreachable anyway; say the hold is inert rather than
				// stay silent (run-5: wildcard quarantine had no kernel
				// form, no SNI entry, and no warning).
				if strings.Contains(r.Host, "*") {
					if p.Defaults.Egress == policy.Allow && enforcing {
						fmt.Fprintf(os.Stderr, "interposed run: wildcard egress quarantine %q cannot be held under default-allow egress; refusing to run (fail-closed) - use default-deny egress or exact hosts\n", r.Host)
						return 1
					}
					fmt.Fprintf(os.Stderr, "interposed run: warning: wildcard egress quarantine %q has no hold form; the names are unreachable only via the default-deny floor\n", r.Host)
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
	guard := !obs && p.Posture == policy.Guard

	cfg := runner.Config{
		Backend: ld,
		Observe: obs,
		Guard:   guard,
		Deny:    deny,
		Sink:    defaults.NewOCSFSink(os.Stdout),
		Status:  os.Stderr,
		Resolve: compile.StatResolver,
		Limits:  cfgLimits,
		Cgroup:  cgLimits,
	}
	// Basic approval (the open-core moat): on an unknown binary, prompt to
	// allow/deny on the terminal. Only in enforce posture (observe holds
	// nothing) and only when stdin is a real terminal; otherwise the unknown
	// stays quarantined (held), which is the safe non-interactive default.
	if guard {
		// GUARD posture wires no approval plane: an unknown binary is denied
		// silently. --approve has nothing to prompt for.
		if *approve && isTerminal(os.Stdin) {
			fmt.Fprintln(os.Stderr, "interposed run: posture guard: no approval path; unknown binaries are denied, --approve is inert")
		}
	} else if *approve && !obs {
		if isTerminal(os.Stdin) {
			cfg.Gate = newPromptGate(os.Stdin, os.Stderr)
		} else {
			fmt.Fprintln(os.Stderr, "interposed run: --approve set but stdin is not a terminal; unknown binaries are held (quarantined)")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(os.Stderr, "interposed: policy %q loaded (%d allowed + %d denied inodes, %s)\n",
		p.Name, countBit(me.Verdicts, compile.AllowExec), len(deny), postureWord(obs, guard))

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

func postureWord(observe, guard bool) string {
	switch {
	case observe:
		return "observe"
	case guard:
		return "guard"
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
